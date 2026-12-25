import UIKit

enum TimelineItem: Equatable {
    case block(FfiBlock)
    case gap(FfiOrdRange)
    case bubble(FfiPendingBubble)

    var itemId: String {
        switch self {
        case .block(let b): return "blk:\(b.ord):\(b.blockId)"
        case .gap(let r): return "gap:\(r.start)-\(r.end)"
        case .bubble(let p): return "bub:\(p.commandId)"
        }
    }

    var revKey: UInt64 {
        switch self {
        case .block(let b): return b.rev
        case .gap(let r): return r.end &- r.start
        case .bubble(let p): return UInt64(p.order) ^ UInt64(p.state.hashValue & 0xFFFF)
        }
    }

    var blockOrd: UInt64? {
        if case .block(let b) = self { return b.ord }
        return nil
    }
}

extension FfiBlock {
    /// Detects whether a block embeds a unified diff or references a remote diff object (`diff_sha256:...`).
    var hasInlineDiff: Bool {
        text.contains("diff --git ") || (text.contains("@@ ") && (text.contains("\n+") || text.contains("\n-")))
    }

    /// Extracts an explicit remote diff object SHA-256 reference if present (e.g., `diff_sha256:abcd1234...`).
    var referencedDiffSha256: String? {
        guard let range = text.range(of: "diff_sha256:") else { return nil }
        let suffix = text[range.upperBound...]
        let token = suffix.prefix { $0.isHexDigit }
        return token.isEmpty ? nil : String(token)
    }

    var supportsDiffViewer: Bool {
        !deleted && (hasInlineDiff || referencedDiffSha256 != nil)
    }
}

/// Height cache keyed by `(itemId, rev, widthBucket)` per ADR §4.1 so
/// upward pagination calculates exact layout offsets with <= 2 pt drift.
final class BlockHeightCache {
    private struct Key: Hashable {
        let id: String
        let rev: UInt64
        let widthBucket: Int
    }

    private var storage: [Key: CGFloat] = [:]
    static let bodyFont = UIFont.preferredFont(forTextStyle: .callout)
    static let metaFont = UIFont.monospacedSystemFont(ofSize: 11, weight: .medium)

    var count: Int { storage.count }

    func height(for item: TimelineItem, containerWidth: CGFloat) -> CGFloat {
        let width = max(200, containerWidth)
        let key = Key(id: item.itemId, rev: item.revKey, widthBucket: Int(width.rounded()))
        if let cached = storage[key] {
            return cached
        }
        let computed = Self.measure(item: item, width: width)
        if storage.count > 4000 {
            storage.removeAll(keepingCapacity: true)
        }
        storage[key] = computed
        return computed
    }

    func clear() {
        storage.removeAll()
    }

    private static func measure(item: TimelineItem, width: CGFloat) -> CGFloat {
        let cardInset: CGFloat = 24 // 12pt left + 12pt right outer padding
        let textInset: CGFloat = 24 // 12pt left + 12pt right inner padding
        let textWidth = max(120, width - cardInset - textInset)
        switch item {
        case .block(let b):
            let display = b.deleted ? "（此块已删除 · 墓碑已保留）" : b.text
            let clipped = display.count > 1200 ? String(display.prefix(1200)) + "…" : display
            let rect = (clipped as NSString).boundingRect(
                with: CGSize(width: textWidth, height: .greatestFiniteMagnitude),
                options: [.usesLineFragmentOrigin, .usesFontLeading],
                attributes: [.font: bodyFont],
                context: nil
            )
            // header(20) + spacing(6) + text + top/bottom padding(20) + outer gap(4)
            return ceil(rect.height) + 54
        case .gap:
            return 64
        case .bubble(let p):
            let rect = (p.text as NSString).boundingRect(
                with: CGSize(width: textWidth, height: .greatestFiniteMagnitude),
                options: [.usesLineFragmentOrigin, .usesFontLeading],
                attributes: [.font: bodyFont],
                context: nil
            )
            // header(20) + text + action row(34) + padding(26)
            return ceil(rect.height) + 86
        }
    }
}

final class BlockCell: UICollectionViewCell {
    static let reuseId = "BlockCell"

    private let card = UIView()
    private let metaLabel = UILabel()
    private let bodyLabel = UILabel()

    override init(frame: CGRect) {
        super.init(frame: frame)
        card.layer.cornerRadius = 12
        card.layer.borderWidth = 0.5
        card.translatesAutoresizingMaskIntoConstraints = false
        contentView.addSubview(card)

        metaLabel.font = BlockHeightCache.metaFont
        metaLabel.textColor = .secondaryLabel
        metaLabel.translatesAutoresizingMaskIntoConstraints = false

        bodyLabel.font = BlockHeightCache.bodyFont
        bodyLabel.numberOfLines = 0
        bodyLabel.textColor = .label
        bodyLabel.translatesAutoresizingMaskIntoConstraints = false

        card.addSubview(metaLabel)
        card.addSubview(bodyLabel)

        NSLayoutConstraint.activate([
            card.topAnchor.constraint(equalTo: contentView.topAnchor, constant: 2),
            card.bottomAnchor.constraint(equalTo: contentView.bottomAnchor, constant: -2),
            card.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: 12),
            card.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -12),

            metaLabel.topAnchor.constraint(equalTo: card.topAnchor, constant: 10),
            metaLabel.leadingAnchor.constraint(equalTo: card.leadingAnchor, constant: 12),
            metaLabel.trailingAnchor.constraint(equalTo: card.trailingAnchor, constant: -12),
            metaLabel.heightAnchor.constraint(equalToConstant: 18),

            bodyLabel.topAnchor.constraint(equalTo: metaLabel.bottomAnchor, constant: 6),
            bodyLabel.leadingAnchor.constraint(equalTo: card.leadingAnchor, constant: 12),
            bodyLabel.trailingAnchor.constraint(equalTo: card.trailingAnchor, constant: -12),
            bodyLabel.bottomAnchor.constraint(lessThanOrEqualTo: card.bottomAnchor, constant: -10),
        ])
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    func configure(with block: FfiBlock) {
        let role: String
        switch block.author {
        case .user:
            role = "USER"
            card.backgroundColor = UIColor.systemBlue.withAlphaComponent(0.10)
            card.layer.borderColor = UIColor.systemBlue.withAlphaComponent(0.28).cgColor
        case .agent:
            role = "AGENT"
            card.backgroundColor = .secondarySystemGroupedBackground
            card.layer.borderColor = UIColor.separator.cgColor
        case .unspecified:
            role = "BLOCK"
            card.backgroundColor = .secondarySystemGroupedBackground
            card.layer.borderColor = UIColor.separator.cgColor
        }
        let sealBadge = block.deleted ? "DELETED" : (block.sealed ? "SEALED" : "LIVE")
        let diffHint = block.supportsDiffViewer ? " · [Diff ▸]" : ""
        metaLabel.text = "#\(block.ord) · \(role) · r\(block.rev) · \(sealBadge) · \(block.blockId)\(diffHint)"
        if block.deleted {
            bodyLabel.text = "（此块已删除 · 墓碑已保留）"
            bodyLabel.textColor = .tertiaryLabel
        } else {
            let text = block.text.count > 1200 ? String(block.text.prefix(1200)) + "…" : block.text
            bodyLabel.text = text
            bodyLabel.textColor = .label
        }
    }
}

final class GapCell: UICollectionViewCell {
    static let reuseId = "GapCell"

    private let card = UIView()
    private let titleLabel = UILabel()
    private let subtitleLabel = UILabel()

    override init(frame: CGRect) {
        super.init(frame: frame)
        card.backgroundColor = UIColor.systemOrange.withAlphaComponent(0.14)
        card.layer.cornerRadius = 10
        card.layer.borderWidth = 1.0
        card.layer.borderColor = UIColor.systemOrange.withAlphaComponent(0.6).cgColor
        card.translatesAutoresizingMaskIntoConstraints = false
        contentView.addSubview(card)

        titleLabel.font = .systemFont(ofSize: 13, weight: .semibold)
        titleLabel.textColor = .systemOrange
        titleLabel.translatesAutoresizingMaskIntoConstraints = false

        subtitleLabel.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        subtitleLabel.textColor = .secondaryLabel
        subtitleLabel.translatesAutoresizingMaskIntoConstraints = false

        card.addSubview(titleLabel)
        card.addSubview(subtitleLabel)

        NSLayoutConstraint.activate([
            card.topAnchor.constraint(equalTo: contentView.topAnchor, constant: 4),
            card.bottomAnchor.constraint(equalTo: contentView.bottomAnchor, constant: -4),
            card.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: 12),
            card.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -12),

            titleLabel.topAnchor.constraint(equalTo: card.topAnchor, constant: 10),
            titleLabel.leadingAnchor.constraint(equalTo: card.leadingAnchor, constant: 12),
            titleLabel.trailingAnchor.constraint(equalTo: card.trailingAnchor, constant: -12),

            subtitleLabel.topAnchor.constraint(equalTo: titleLabel.bottomAnchor, constant: 4),
            subtitleLabel.leadingAnchor.constraint(equalTo: card.leadingAnchor, constant: 12),
            subtitleLabel.trailingAnchor.constraint(equalTo: card.trailingAnchor, constant: -12),
        ])
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    func configure(with range: FfiOrdRange) {
        let count = range.end >= range.start ? (range.end - range.start + 1) : 0
        titleLabel.text = "缺页范围 #\(range.start) – #\(range.end)（缺失 \(count) 块）"
        subtitleLabel.text = "本机未保存此区间 · 显式缺页（联机后按需补齐，不视为空白）"
        accessibilityIdentifier = "gap-cell-\(range.start)-\(range.end)"
    }
}

final class BubbleCell: UICollectionViewCell {
    static let reuseId = "BubbleCell"

    private let card = UIView()
    private let headerLabel = UILabel()
    private let bodyLabel = UILabel()
    private let followUpButton = UIButton(type: .system)
    private let cancelButton = UIButton(type: .system)

    var onFollowUp: (() -> Void)?
    var onCancel: (() -> Void)?

    override init(frame: CGRect) {
        super.init(frame: frame)
        card.backgroundColor = UIColor.systemIndigo.withAlphaComponent(0.11)
        card.layer.cornerRadius = 12
        card.layer.borderWidth = 1.0
        card.layer.borderColor = UIColor.systemIndigo.withAlphaComponent(0.35).cgColor
        card.translatesAutoresizingMaskIntoConstraints = false
        contentView.addSubview(card)

        headerLabel.font = BlockHeightCache.metaFont
        headerLabel.textColor = .systemIndigo
        headerLabel.translatesAutoresizingMaskIntoConstraints = false

        bodyLabel.font = BlockHeightCache.bodyFont
        bodyLabel.numberOfLines = 0
        bodyLabel.textColor = .label
        bodyLabel.translatesAutoresizingMaskIntoConstraints = false

        var fuCfg = UIButton.Configuration.tinted()
        fuCfg.title = "追问"
        fuCfg.buttonSize = .mini
        followUpButton.configuration = fuCfg
        followUpButton.addTarget(self, action: #selector(tappedFollowUp), for: .touchUpInside)

        var cancelCfg = UIButton.Configuration.tinted()
        cancelCfg.title = "取消"
        cancelCfg.baseForegroundColor = .systemRed
        cancelCfg.baseBackgroundColor = .systemRed
        cancelCfg.buttonSize = .mini
        cancelButton.configuration = cancelCfg
        cancelButton.addTarget(self, action: #selector(tappedCancel), for: .touchUpInside)

        let buttons = UIStackView(arrangedSubviews: [followUpButton, cancelButton, UIView()])
        buttons.axis = .horizontal
        buttons.spacing = 8
        buttons.translatesAutoresizingMaskIntoConstraints = false

        card.addSubview(headerLabel)
        card.addSubview(bodyLabel)
        card.addSubview(buttons)

        NSLayoutConstraint.activate([
            card.topAnchor.constraint(equalTo: contentView.topAnchor, constant: 3),
            card.bottomAnchor.constraint(equalTo: contentView.bottomAnchor, constant: -3),
            card.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: 12),
            card.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -12),

            headerLabel.topAnchor.constraint(equalTo: card.topAnchor, constant: 10),
            headerLabel.leadingAnchor.constraint(equalTo: card.leadingAnchor, constant: 12),
            headerLabel.trailingAnchor.constraint(equalTo: card.trailingAnchor, constant: -12),

            bodyLabel.topAnchor.constraint(equalTo: headerLabel.bottomAnchor, constant: 6),
            bodyLabel.leadingAnchor.constraint(equalTo: card.leadingAnchor, constant: 12),
            bodyLabel.trailingAnchor.constraint(equalTo: card.trailingAnchor, constant: -12),

            buttons.topAnchor.constraint(equalTo: bodyLabel.bottomAnchor, constant: 8),
            buttons.leadingAnchor.constraint(equalTo: card.leadingAnchor, constant: 12),
            buttons.trailingAnchor.constraint(equalTo: card.trailingAnchor, constant: -12),
            buttons.bottomAnchor.constraint(equalTo: card.bottomAnchor, constant: -10),
            buttons.heightAnchor.constraint(equalToConstant: 28),
        ])
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    func configure(with bubble: FfiPendingBubble) {
        let stateLabel: String
        switch bubble.state {
        case .saved: stateLabel = "本机已落盘 (Saved)"
        case .sent: stateLabel = "已发出待确认 (Sent)"
        case .accepted: stateLabel = "Home 已接收 (Accepted)"
        case .rejected: stateLabel = "已拒绝 (Rejected)"
        case .withdrawn: stateLabel = "已撤回 (Withdrawn)"
        case .needsReview: stateLabel = "需人工核查 (NeedsReview)"
        }
        let dep = bubble.dependsOn.map { " · dep:\($0)" } ?? ""
        headerLabel.text = "待发气泡 · \(stateLabel) · task:\(bubble.task)\(dep)"
        bodyLabel.text = bubble.text
        accessibilityIdentifier = "bubble-cell-\(bubble.commandId)"
    }

    @objc private func tappedFollowUp() { onFollowUp?() }
    @objc private func tappedCancel() { onCancel?() }
}
