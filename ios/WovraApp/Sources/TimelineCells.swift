import UIKit

/// Restrained adaptive design tokens inspired by T3 Code & Lody iOS.
enum WovraTheme {
    static let canvas = UIColor { tc in
        tc.userInterfaceStyle == .dark
            ? UIColor(red: 0.043, green: 0.051, blue: 0.071, alpha: 1.0) // #0B0D12
            : UIColor(red: 0.969, green: 0.973, blue: 0.980, alpha: 1.0) // #F7F8FA
    }

    static let surface = UIColor { tc in
        tc.userInterfaceStyle == .dark
            ? UIColor(red: 0.082, green: 0.094, blue: 0.125, alpha: 1.0) // #151820
            : UIColor.white
    }

    static let surfaceSecondary = UIColor { tc in
        tc.userInterfaceStyle == .dark
            ? UIColor(red: 0.114, green: 0.129, blue: 0.173, alpha: 1.0) // #1D212C
            : UIColor(red: 0.945, green: 0.953, blue: 0.969, alpha: 1.0) // #F1F3F7
    }

    static let hairline = UIColor { tc in
        tc.userInterfaceStyle == .dark
            ? UIColor.white.withAlphaComponent(0.09)
            : UIColor.black.withAlphaComponent(0.08)
    }

    static let accent = UIColor { tc in
        tc.userInterfaceStyle == .dark
            ? UIColor(red: 0.431, green: 0.553, blue: 1.000, alpha: 1.0) // #6E8DFF
            : UIColor(red: 0.231, green: 0.357, blue: 0.859, alpha: 1.0) // #3B5BDB
    }

    static let userBubbleFill = UIColor { tc in
        tc.userInterfaceStyle == .dark
            ? UIColor(red: 0.365, green: 0.478, blue: 0.960, alpha: 0.16)
            : UIColor(red: 0.231, green: 0.357, blue: 0.859, alpha: 0.085)
    }

    static let userBubbleBorder = UIColor { tc in
        tc.userInterfaceStyle == .dark
            ? UIColor(red: 0.431, green: 0.553, blue: 1.000, alpha: 0.28)
            : UIColor(red: 0.231, green: 0.357, blue: 0.859, alpha: 0.18)
    }

    static let online = UIColor { tc in
        tc.userInterfaceStyle == .dark
            ? UIColor(red: 0.204, green: 0.827, blue: 0.600, alpha: 1.0) // #34D399
            : UIColor(red: 0.020, green: 0.588, blue: 0.412, alpha: 1.0) // #059669
    }

    /// High-contrast diff addition green (>= 4.5:1 on light surface and dark surface).
    static let diffAdded = UIColor { tc in
        tc.userInterfaceStyle == .dark
            ? UIColor(red: 0.290, green: 0.871, blue: 0.502, alpha: 1.0) // #4ADE80
            : UIColor(red: 0.082, green: 0.502, blue: 0.239, alpha: 1.0) // #15803D
    }

    /// High-contrast metadata text for `#ord · rN` and subtle captions (>= 5:1 in both themes).
    static let metaMuted = UIColor { tc in
        tc.userInterfaceStyle == .dark
            ? UIColor(red: 0.616, green: 0.651, blue: 0.725, alpha: 1.0) // #9DA6B9
            : UIColor(red: 0.353, green: 0.380, blue: 0.439, alpha: 1.0) // #5A6170
    }

    /// High-contrast composer status text (>= 7:1 in Light and Dark).
    static let statusTextNormal = UIColor { tc in
        tc.userInterfaceStyle == .dark
            ? UIColor(red: 0.639, green: 0.678, blue: 0.749, alpha: 1.0) // #A3ADBF
            : UIColor(red: 0.294, green: 0.333, blue: 0.388, alpha: 1.0) // #4B5563
    }

    static let statusTextWarning = UIColor { tc in
        tc.userInterfaceStyle == .dark
            ? UIColor(red: 0.984, green: 0.749, blue: 0.141, alpha: 1.0) // #FBBF24
            : UIColor(red: 0.604, green: 0.204, blue: 0.071, alpha: 1.0) // #9A3412
    }

    static let statusTextError = UIColor { tc in
        tc.userInterfaceStyle == .dark
            ? UIColor(red: 0.988, green: 0.647, blue: 0.647, alpha: 1.0) // #FCA5A5
            : UIColor(red: 0.725, green: 0.110, blue: 0.110, alpha: 1.0) // #B91C1C
    }

    static let amber = UIColor { tc in
        tc.userInterfaceStyle == .dark
            ? UIColor(red: 0.984, green: 0.749, blue: 0.141, alpha: 1.0) // #FBBF24
            : UIColor(red: 0.800, green: 0.440, blue: 0.020, alpha: 1.0) // #CC7005
    }

    static let pending = UIColor { tc in
        tc.userInterfaceStyle == .dark
            ? UIColor(red: 0.545, green: 0.580, blue: 0.980, alpha: 1.0) // #8B94FA
            : UIColor(red: 0.310, green: 0.275, blue: 0.898, alpha: 1.0) // #4F46E5
    }

    static let danger = UIColor { tc in
        tc.userInterfaceStyle == .dark
            ? UIColor(red: 0.973, green: 0.443, blue: 0.443, alpha: 1.0) // #F87171
            : UIColor(red: 0.820, green: 0.149, blue: 0.180, alpha: 1.0) // #D1262E
    }
}

/// UIButton subclass that guarantees a minimum 44×44pt accessible tap target even when
/// rendering a compact visual pill or circular icon inside.
final class AccessibleTouchButton: UIButton {
    var minHitTargetSize: CGSize = CGSize(width: 44, height: 44)

    override func point(inside point: CGPoint, with event: UIEvent?) -> Bool {
        let dx = max(0, (minHitTargetSize.width - bounds.width) / 2)
        let dy = max(0, (minHitTargetSize.height - bounds.height) / 2)
        return bounds.insetBy(dx: -dx, dy: -dy).contains(point)
    }
}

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
    static let bodyFont = UIFont.systemFont(ofSize: 15, weight: .regular)
    static let diffBodyFont = UIFont.monospacedSystemFont(ofSize: 12.5, weight: .regular)
    static let deletedBodyFont = UIFont.italicSystemFont(ofSize: 14)
    static let metaFont = UIFont.monospacedSystemFont(ofSize: 11, weight: .medium)
    static let bodyLineSpacing: CGFloat = 3.5

    var count: Int { storage.count }

    func height(for item: TimelineItem, containerWidth: CGFloat, attachmentsCount: Int = 0) -> CGFloat {
        let width = max(200, containerWidth)
        let attBucket = attachmentsCount > 0 ? 1 : 0
        let key = Key(id: item.itemId, rev: item.revKey ^ (UInt64(attBucket) << 56), widthBucket: Int(width.rounded()))
        if let cached = storage[key] {
            return cached
        }
        let computed = Self.measure(item: item, width: width, hasAttachments: attachmentsCount > 0)
        if storage.count > 4000 {
            storage.removeAll(keepingCapacity: true)
        }
        storage[key] = computed
        return computed
    }

    func clear() {
        storage.removeAll()
    }

    /// Single source of truth for rendered body attributed text used by BOTH `BlockCell` and `BlockHeightCache.measure`.
    static func attributedBody(for block: FfiBlock) -> NSAttributedString {
        if block.deleted {
            let paragraph = NSMutableParagraphStyle()
            paragraph.lineSpacing = 2.5
            return NSAttributedString(
                string: "（此块已删除 · 墓碑已保留）",
                attributes: [
                    .font: deletedBodyFont,
                    .foregroundColor: UIColor.tertiaryLabel,
                    .paragraphStyle: paragraph,
                ]
            )
        }
        let clipped = block.text.count > 1200 ? String(block.text.prefix(1200)) + "…" : block.text
        if block.hasInlineDiff {
            return attributedDiffPreview(clipped)
        }
        return MarkdownAttributedRenderer.render(clipped, textColor: .label)
    }

    static func attributedProse(_ text: String, color: UIColor) -> NSAttributedString {
        let paragraph = NSMutableParagraphStyle()
        paragraph.lineSpacing = bodyLineSpacing
        return NSAttributedString(
            string: text,
            attributes: [
                .font: bodyFont,
                .foregroundColor: color,
                .paragraphStyle: paragraph,
            ]
        )
    }

    private static func attributedDiffPreview(_ text: String) -> NSAttributedString {
        let paragraph = NSMutableParagraphStyle()
        paragraph.lineSpacing = 2.5
        let result = NSMutableAttributedString()
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false)
        for (idx, lineSub) in lines.enumerated() {
            let line = String(lineSub)
            let suffix = idx < lines.count - 1 ? "\n" : ""
            let color: UIColor
            let weight: UIFont.Weight
            if line.hasPrefix("+++") || line.hasPrefix("---") || line.hasPrefix("diff --git") {
                color = .secondaryLabel
                weight = .semibold
            } else if line.hasPrefix("@@") {
                color = WovraTheme.accent
                weight = .medium
            } else if line.hasPrefix("+") {
                color = WovraTheme.diffAdded
                weight = .regular
            } else if line.hasPrefix("-") {
                color = WovraTheme.danger
                weight = .regular
            } else {
                color = .label
                weight = .regular
            }
            result.append(NSAttributedString(
                string: line + suffix,
                attributes: [
                    .font: UIFont.monospacedSystemFont(ofSize: 12.5, weight: weight),
                    .foregroundColor: color,
                    .paragraphStyle: paragraph,
                ]
            ))
        }
        return result
    }

    private static func measure(item: TimelineItem, width: CGFloat, hasAttachments: Bool) -> CGFloat {
        switch item {
        case .block(let b):
            // User bubble: outer(44+14=58) + inner(14+14=28) = 86
            // Agent/other card: outer(14+14=28) + inner(14+14=28) = 56
            let horizontalInset: CGFloat = (b.author == .user) ? 86 : 56
            let textWidth = max(120, width - horizontalInset)
            let attributed = attributedBody(for: b)
            let rect = attributed.boundingRect(
                with: CGSize(width: textWidth, height: .greatestFiniteMagnitude),
                options: [.usesLineFragmentOrigin, .usesFontLeading],
                context: nil
            )
            let attachmentExtra: CGFloat = hasAttachments ? 74 : 0
            // outer(5+5=10) + cardTop(11) + header(22) + gap(8) + text + cardBottom(12) + safety(3) = 66
            return ceil(rect.height) + 66 + attachmentExtra

        case .gap:
            return 68

        case .bubble(let p):
            // outer(14+14=28) + inner(14+14=28) = 56
            let textWidth = max(120, width - 56)
            let attributed = attributedProse(p.text, color: .label)
            let rect = attributed.boundingRect(
                with: CGSize(width: textWidth, height: .greatestFiniteMagnitude),
                options: [.usesLineFragmentOrigin, .usesFontLeading],
                context: nil
            )
            // outer(5+5=10) + cardTop(11) + header(22) + gap(8) + text + preAction(2) + actions(44) + cardBottom(3) + safety(4) = 104
            return ceil(rect.height) + 104
        }
    }
}

final class BlockCell: UICollectionViewCell {
    static let reuseId = "BlockCell"

    private let card = UIView()
    private let headerRow = UIView()
    private let statusDot = UIView()
    private let roleBadge = UILabel()
    private let metaLabel = UILabel()
    private let statePill = UILabel()
    private let diffPill = UIView()
    private let diffPillLabel = UILabel()
    private let bodyLabel = UILabel()
    private let attachmentsScrollView = UIScrollView()
    private let attachmentsStack = UIStackView()
    private var attachmentsHeightConstraint: NSLayoutConstraint!
    private var boundAttachments: [V2Attachment] = []
    private var reuseToken: UInt64 = 0

    var onAttachmentTapped: ((V2Attachment) -> Void)?

    private var cardLeadingConstraint: NSLayoutConstraint!
    private var currentAuthor: FfiBlockAuthor = .agent
    private var isDeletedBlock = false

    override init(frame: CGRect) {
        super.init(frame: frame)
        backgroundColor = .clear
        contentView.backgroundColor = .clear

        card.layer.cornerRadius = 16
        card.layer.cornerCurve = .continuous
        card.layer.borderWidth = 0.5
        card.translatesAutoresizingMaskIntoConstraints = false
        contentView.addSubview(card)

        headerRow.translatesAutoresizingMaskIntoConstraints = false

        statusDot.layer.cornerRadius = 3.5
        statusDot.translatesAutoresizingMaskIntoConstraints = false

        roleBadge.font = .systemFont(ofSize: 12, weight: .semibold)
        roleBadge.translatesAutoresizingMaskIntoConstraints = false

        metaLabel.font = .monospacedSystemFont(ofSize: 10.5, weight: .medium)
        metaLabel.textColor = WovraTheme.metaMuted
        metaLabel.lineBreakMode = .byTruncatingMiddle
        metaLabel.translatesAutoresizingMaskIntoConstraints = false

        statePill.font = .monospacedSystemFont(ofSize: 10, weight: .medium)
        statePill.textAlignment = .center
        statePill.layer.cornerRadius = 7
        statePill.layer.cornerCurve = .continuous
        statePill.layer.masksToBounds = true
        statePill.translatesAutoresizingMaskIntoConstraints = false

        diffPill.layer.cornerRadius = 10
        diffPill.layer.cornerCurve = .continuous
        diffPill.layer.borderWidth = 0.5
        diffPill.isHidden = true
        diffPill.translatesAutoresizingMaskIntoConstraints = false

        diffPillLabel.font = .systemFont(ofSize: 11, weight: .semibold)
        diffPillLabel.textColor = WovraTheme.accent
        diffPillLabel.text = "查看 Diff ▸"
        diffPillLabel.translatesAutoresizingMaskIntoConstraints = false
        diffPill.addSubview(diffPillLabel)

        let leftStack = UIStackView(arrangedSubviews: [statusDot, roleBadge, metaLabel])
        leftStack.axis = .horizontal
        leftStack.alignment = .center
        leftStack.spacing = 6
        leftStack.translatesAutoresizingMaskIntoConstraints = false

        let rightStack = UIStackView(arrangedSubviews: [statePill, diffPill])
        rightStack.axis = .horizontal
        rightStack.alignment = .center
        rightStack.spacing = 6
        rightStack.translatesAutoresizingMaskIntoConstraints = false

        headerRow.addSubview(leftStack)
        headerRow.addSubview(rightStack)

        bodyLabel.numberOfLines = 0
        bodyLabel.translatesAutoresizingMaskIntoConstraints = false

        attachmentsScrollView.showsHorizontalScrollIndicator = false
        attachmentsScrollView.isHidden = true
        attachmentsScrollView.translatesAutoresizingMaskIntoConstraints = false

        attachmentsStack.axis = .horizontal
        attachmentsStack.spacing = 8
        attachmentsStack.alignment = .center
        attachmentsStack.translatesAutoresizingMaskIntoConstraints = false
        attachmentsScrollView.addSubview(attachmentsStack)

        card.addSubview(headerRow)
        card.addSubview(bodyLabel)
        card.addSubview(attachmentsScrollView)

        cardLeadingConstraint = card.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: 14)
        attachmentsHeightConstraint = attachmentsScrollView.heightAnchor.constraint(equalToConstant: 0)

        NSLayoutConstraint.activate([
            card.topAnchor.constraint(equalTo: contentView.topAnchor, constant: 5),
            card.bottomAnchor.constraint(equalTo: contentView.bottomAnchor, constant: -5),
            cardLeadingConstraint,
            card.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -14),

            headerRow.topAnchor.constraint(equalTo: card.topAnchor, constant: 11),
            headerRow.leadingAnchor.constraint(equalTo: card.leadingAnchor, constant: 14),
            headerRow.trailingAnchor.constraint(equalTo: card.trailingAnchor, constant: -14),
            headerRow.heightAnchor.constraint(equalToConstant: 22),

            statusDot.widthAnchor.constraint(equalToConstant: 7),
            statusDot.heightAnchor.constraint(equalToConstant: 7),

            leftStack.leadingAnchor.constraint(equalTo: headerRow.leadingAnchor),
            leftStack.centerYAnchor.constraint(equalTo: headerRow.centerYAnchor),
            leftStack.trailingAnchor.constraint(lessThanOrEqualTo: rightStack.leadingAnchor, constant: -8),

            rightStack.trailingAnchor.constraint(equalTo: headerRow.trailingAnchor),
            rightStack.centerYAnchor.constraint(equalTo: headerRow.centerYAnchor),

            statePill.heightAnchor.constraint(equalToConstant: 18),
            statePill.widthAnchor.constraint(greaterThanOrEqualToConstant: 42),

            diffPill.heightAnchor.constraint(equalToConstant: 21),
            diffPillLabel.leadingAnchor.constraint(equalTo: diffPill.leadingAnchor, constant: 8),
            diffPillLabel.trailingAnchor.constraint(equalTo: diffPill.trailingAnchor, constant: -8),
            diffPillLabel.centerYAnchor.constraint(equalTo: diffPill.centerYAnchor),

            bodyLabel.topAnchor.constraint(equalTo: headerRow.bottomAnchor, constant: 8),
            bodyLabel.leadingAnchor.constraint(equalTo: card.leadingAnchor, constant: 14),
            bodyLabel.trailingAnchor.constraint(equalTo: card.trailingAnchor, constant: -14),

            attachmentsScrollView.topAnchor.constraint(equalTo: bodyLabel.bottomAnchor, constant: 8),
            attachmentsScrollView.leadingAnchor.constraint(equalTo: card.leadingAnchor, constant: 14),
            attachmentsScrollView.trailingAnchor.constraint(equalTo: card.trailingAnchor, constant: -14),
            attachmentsScrollView.bottomAnchor.constraint(lessThanOrEqualTo: card.bottomAnchor, constant: -10),
            attachmentsHeightConstraint,

            attachmentsStack.topAnchor.constraint(equalTo: attachmentsScrollView.contentLayoutGuide.topAnchor),
            attachmentsStack.bottomAnchor.constraint(equalTo: attachmentsScrollView.contentLayoutGuide.bottomAnchor),
            attachmentsStack.leadingAnchor.constraint(equalTo: attachmentsScrollView.contentLayoutGuide.leadingAnchor),
            attachmentsStack.trailingAnchor.constraint(equalTo: attachmentsScrollView.contentLayoutGuide.trailingAnchor),
            attachmentsStack.heightAnchor.constraint(equalTo: attachmentsScrollView.frameLayoutGuide.heightAnchor),
        ])

        leftStack.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        rightStack.setContentCompressionResistancePriority(.required, for: .horizontal)
        roleBadge.setContentCompressionResistancePriority(.required, for: .horizontal)
        metaLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)

        registerForTraitChanges([UITraitUserInterfaceStyle.self]) { (self: BlockCell, _) in
            self.applySurfaceBorders()
        }
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    func configure(
        with block: FfiBlock,
        attachments: [V2Attachment] = [],
        imageProvider: ((V2Attachment) -> UIImage?)? = nil,
        imageLoader: ((V2Attachment, @escaping (UIImage?) -> Void) -> Void)? = nil
    ) {
        reuseToken &+= 1
        let capturedToken = reuseToken
        currentAuthor = block.author
        isDeletedBlock = block.deleted
        boundAttachments = attachments

        switch block.author {
        case .user:
            cardLeadingConstraint.constant = 44
            card.backgroundColor = WovraTheme.userBubbleFill
            roleBadge.text = "You"
            roleBadge.textColor = WovraTheme.accent
            statusDot.backgroundColor = WovraTheme.accent
        case .agent:
            cardLeadingConstraint.constant = 14
            card.backgroundColor = WovraTheme.surface
            roleBadge.text = "Agent"
            roleBadge.textColor = .label
            statusDot.backgroundColor = block.deleted ? .tertiaryLabel : (block.sealed ? WovraTheme.online : WovraTheme.accent)
        case .unspecified:
            cardLeadingConstraint.constant = 14
            card.backgroundColor = WovraTheme.surface
            roleBadge.text = "Block"
            roleBadge.textColor = .secondaryLabel
            statusDot.backgroundColor = .tertiaryLabel
        }

        metaLabel.text = "#\(block.ord) · r\(block.rev)"

        if block.deleted {
            statePill.text = " Deleted "
            statePill.textColor = .tertiaryLabel
            statePill.backgroundColor = WovraTheme.surfaceSecondary
        } else if block.sealed {
            statePill.text = " Sealed "
            statePill.textColor = (block.author == .user) ? WovraTheme.accent : .secondaryLabel
            statePill.backgroundColor = (block.author == .user)
                ? WovraTheme.accent.withAlphaComponent(0.12)
                : WovraTheme.surfaceSecondary
        } else {
            statePill.text = " Live "
            statePill.textColor = WovraTheme.online
            statePill.backgroundColor = WovraTheme.online.withAlphaComponent(0.14)
        }

        diffPill.isHidden = !block.supportsDiffViewer
        diffPill.backgroundColor = WovraTheme.accent.withAlphaComponent(0.12)

        bodyLabel.attributedText = BlockHeightCache.attributedBody(for: block)
        renderAttachments(attachments, token: capturedToken, imageProvider: imageProvider, imageLoader: imageLoader)
        applySurfaceBorders()
    }

    private func renderAttachments(
        _ attachments: [V2Attachment],
        token: UInt64,
        imageProvider: ((V2Attachment) -> UIImage?)?,
        imageLoader: ((V2Attachment, @escaping (UIImage?) -> Void) -> Void)?
    ) {
        attachmentsStack.arrangedSubviews.forEach { $0.removeFromSuperview() }
        guard !attachments.isEmpty else {
            attachmentsScrollView.isHidden = true
            attachmentsHeightConstraint.constant = 0
            return
        }
        attachmentsScrollView.isHidden = false
        attachmentsHeightConstraint.constant = 64

        for (index, att) in attachments.enumerated() {
            if att.isImage {
                let btn = UIButton(type: .custom)
                btn.tag = index
                btn.backgroundColor = WovraTheme.surfaceSecondary
                btn.layer.cornerRadius = 10
                btn.layer.cornerCurve = .continuous
                btn.clipsToBounds = true
                btn.translatesAutoresizingMaskIntoConstraints = false
                btn.widthAnchor.constraint(equalToConstant: 58).isActive = true
                btn.heightAnchor.constraint(equalToConstant: 58).isActive = true
                btn.addTarget(self, action: #selector(tappedAttachmentItem(_:)), for: .touchUpInside)

                let imgView = UIImageView()
                imgView.contentMode = .scaleAspectFill
                imgView.clipsToBounds = true
                imgView.isUserInteractionEnabled = false
                imgView.translatesAutoresizingMaskIntoConstraints = false
                btn.addSubview(imgView)
                NSLayoutConstraint.activate([
                    imgView.topAnchor.constraint(equalTo: btn.topAnchor),
                    imgView.bottomAnchor.constraint(equalTo: btn.bottomAnchor),
                    imgView.leadingAnchor.constraint(equalTo: btn.leadingAnchor),
                    imgView.trailingAnchor.constraint(equalTo: btn.trailingAnchor),
                ])

                if let cached = imageProvider?(att) {
                    imgView.image = cached
                } else {
                    imgView.image = UIImage(systemName: "photo")
                    imgView.tintColor = .tertiaryLabel
                    imgView.contentMode = .center
                    imageLoader?(att) { [weak self, weak imgView] loaded in
                        guard let self, self.reuseToken == token, let loaded, let imgView else { return }
                        imgView.contentMode = .scaleAspectFill
                        imgView.image = loaded
                    }
                }
                attachmentsStack.addArrangedSubview(btn)
            } else {
                var cfg = UIButton.Configuration.filled()
                cfg.cornerStyle = .medium
                cfg.baseBackgroundColor = WovraTheme.surfaceSecondary
                cfg.baseForegroundColor = .label
                cfg.image = UIImage(systemName: "doc.fill", withConfiguration: UIImage.SymbolConfiguration(pointSize: 12, weight: .medium))
                cfg.imagePadding = 5
                cfg.contentInsets = NSDirectionalEdgeInsets(top: 6, leading: 10, bottom: 6, trailing: 10)
                let shortName = att.filename.count > 18 ? String(att.filename.prefix(16)) + "…" : att.filename
                cfg.attributedTitle = AttributedString(
                    "\(shortName) · \(WorkbenchLogic.formatAttachmentSize(att.byteSize))",
                    attributes: AttributeContainer([.font: UIFont.systemFont(ofSize: 11.5, weight: .medium)])
                )
                let chip = UIButton(configuration: cfg)
                chip.tag = index
                chip.addTarget(self, action: #selector(tappedAttachmentItem(_:)), for: .touchUpInside)
                attachmentsStack.addArrangedSubview(chip)
            }
        }
    }

    @objc private func tappedAttachmentItem(_ sender: UIButton) {
        guard sender.tag >= 0, sender.tag < boundAttachments.count else { return }
        onAttachmentTapped?(boundAttachments[sender.tag])
    }

    private func applySurfaceBorders() {
        if currentAuthor == .user {
            card.layer.borderColor = WovraTheme.userBubbleBorder.resolvedColor(with: traitCollection).cgColor
        } else {
            card.layer.borderColor = WovraTheme.hairline.resolvedColor(with: traitCollection).cgColor
        }
        diffPill.layer.borderColor = WovraTheme.accent.withAlphaComponent(0.28).resolvedColor(with: traitCollection).cgColor
    }
}

final class GapCell: UICollectionViewCell {
    static let reuseId = "GapCell"

    private let card = UIView()
    private let accentBar = UIView()
    private let iconContainer = UIView()
    private let iconView = UIImageView()
    private let titleLabel = UILabel()
    private let subtitleLabel = UILabel()

    override init(frame: CGRect) {
        super.init(frame: frame)
        backgroundColor = .clear
        contentView.backgroundColor = .clear

        card.backgroundColor = WovraTheme.amber.withAlphaComponent(0.09)
        card.layer.cornerRadius = 14
        card.layer.cornerCurve = .continuous
        card.layer.borderWidth = 0.5
        card.clipsToBounds = true
        card.translatesAutoresizingMaskIntoConstraints = false
        contentView.addSubview(card)

        accentBar.backgroundColor = WovraTheme.amber
        accentBar.translatesAutoresizingMaskIntoConstraints = false
        card.addSubview(accentBar)

        iconContainer.backgroundColor = WovraTheme.amber.withAlphaComponent(0.16)
        iconContainer.layer.cornerRadius = 8
        iconContainer.layer.cornerCurve = .continuous
        iconContainer.translatesAutoresizingMaskIntoConstraints = false
        card.addSubview(iconContainer)

        let iconCfg = UIImage.SymbolConfiguration(pointSize: 14, weight: .semibold)
        iconView.image = UIImage(systemName: "ellipsis.rectangle", withConfiguration: iconCfg)
        iconView.tintColor = WovraTheme.amber
        iconView.contentMode = .scaleAspectFit
        iconView.translatesAutoresizingMaskIntoConstraints = false
        iconContainer.addSubview(iconView)

        titleLabel.font = .systemFont(ofSize: 13, weight: .semibold)
        titleLabel.textColor = WovraTheme.amber
        titleLabel.translatesAutoresizingMaskIntoConstraints = false

        subtitleLabel.font = .systemFont(ofSize: 11.5, weight: .regular)
        subtitleLabel.textColor = .secondaryLabel
        subtitleLabel.translatesAutoresizingMaskIntoConstraints = false

        let textStack = UIStackView(arrangedSubviews: [titleLabel, subtitleLabel])
        textStack.axis = .vertical
        textStack.spacing = 2
        textStack.translatesAutoresizingMaskIntoConstraints = false
        card.addSubview(textStack)

        NSLayoutConstraint.activate([
            card.topAnchor.constraint(equalTo: contentView.topAnchor, constant: 5),
            card.bottomAnchor.constraint(equalTo: contentView.bottomAnchor, constant: -5),
            card.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: 14),
            card.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -14),

            accentBar.topAnchor.constraint(equalTo: card.topAnchor),
            accentBar.bottomAnchor.constraint(equalTo: card.bottomAnchor),
            accentBar.leadingAnchor.constraint(equalTo: card.leadingAnchor),
            accentBar.widthAnchor.constraint(equalToConstant: 3.5),

            iconContainer.leadingAnchor.constraint(equalTo: accentBar.trailingAnchor, constant: 11),
            iconContainer.centerYAnchor.constraint(equalTo: card.centerYAnchor),
            iconContainer.widthAnchor.constraint(equalToConstant: 32),
            iconContainer.heightAnchor.constraint(equalToConstant: 32),

            iconView.centerXAnchor.constraint(equalTo: iconContainer.centerXAnchor),
            iconView.centerYAnchor.constraint(equalTo: iconContainer.centerYAnchor),

            textStack.leadingAnchor.constraint(equalTo: iconContainer.trailingAnchor, constant: 10),
            textStack.trailingAnchor.constraint(equalTo: card.trailingAnchor, constant: -14),
            textStack.centerYAnchor.constraint(equalTo: card.centerYAnchor),
        ])

        updateBorderColor()
        registerForTraitChanges([UITraitUserInterfaceStyle.self]) { (self: GapCell, _) in
            self.updateBorderColor()
        }
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    private func updateBorderColor() {
        card.layer.borderColor = WovraTheme.amber.withAlphaComponent(0.32).resolvedColor(with: traitCollection).cgColor
    }

    func configure(with range: FfiOrdRange) {
        let count = range.end >= range.start ? (range.end - range.start + 1) : 0
        titleLabel.text = "缺页范围 #\(range.start) – #\(range.end)（缺失 \(count) 块）"
        subtitleLabel.text = "本机未保存此区间 · 联机后按需补齐"
        accessibilityIdentifier = "gap-cell-\(range.start)-\(range.end)"
    }
}

final class BubbleCell: UICollectionViewCell {
    static let reuseId = "BubbleCell"

    private let card = UIView()
    private let headerRow = UIView()
    private let stateDot = UIView()
    private let taskLabel = UILabel()
    private let statePill = UILabel()
    private let bodyLabel = UILabel()
    private let followUpButton = AccessibleTouchButton(type: .system)
    private let cancelButton = AccessibleTouchButton(type: .system)
    private let durabilityCaption = UILabel()

    var onFollowUp: (() -> Void)?
    var onCancel: (() -> Void)?

    override init(frame: CGRect) {
        super.init(frame: frame)
        backgroundColor = .clear
        contentView.backgroundColor = .clear

        card.backgroundColor = WovraTheme.pending.withAlphaComponent(0.085)
        card.layer.cornerRadius = 16
        card.layer.cornerCurve = .continuous
        card.layer.borderWidth = 0.5
        card.translatesAutoresizingMaskIntoConstraints = false
        contentView.addSubview(card)

        headerRow.translatesAutoresizingMaskIntoConstraints = false

        stateDot.layer.cornerRadius = 3.5
        stateDot.backgroundColor = WovraTheme.pending
        stateDot.translatesAutoresizingMaskIntoConstraints = false

        taskLabel.font = .monospacedSystemFont(ofSize: 11, weight: .medium)
        taskLabel.textColor = .secondaryLabel
        taskLabel.lineBreakMode = .byTruncatingMiddle
        taskLabel.translatesAutoresizingMaskIntoConstraints = false

        statePill.font = .systemFont(ofSize: 10.5, weight: .semibold)
        statePill.textAlignment = .center
        statePill.layer.cornerRadius = 9
        statePill.layer.cornerCurve = .continuous
        statePill.layer.masksToBounds = true
        statePill.translatesAutoresizingMaskIntoConstraints = false

        let leftStack = UIStackView(arrangedSubviews: [stateDot, taskLabel])
        leftStack.axis = .horizontal
        leftStack.alignment = .center
        leftStack.spacing = 6
        leftStack.translatesAutoresizingMaskIntoConstraints = false

        headerRow.addSubview(leftStack)
        headerRow.addSubview(statePill)

        bodyLabel.numberOfLines = 0
        bodyLabel.translatesAutoresizingMaskIntoConstraints = false

        var fuCfg = UIButton.Configuration.tinted()
        fuCfg.cornerStyle = .capsule
        fuCfg.buttonSize = .mini
        fuCfg.baseForegroundColor = WovraTheme.pending
        fuCfg.baseBackgroundColor = WovraTheme.pending
        fuCfg.background.backgroundInsets = NSDirectionalEdgeInsets(top: 8, leading: 0, bottom: 8, trailing: 0)
        fuCfg.image = UIImage(systemName: "arrowshape.turn.up.left", withConfiguration: UIImage.SymbolConfiguration(pointSize: 10, weight: .semibold))
        fuCfg.imagePadding = 4
        fuCfg.contentInsets = NSDirectionalEdgeInsets(top: 13, leading: 11, bottom: 13, trailing: 11)
        fuCfg.attributedTitle = AttributedString(
            "追问",
            attributes: AttributeContainer([.font: UIFont.systemFont(ofSize: 11.5, weight: .semibold)])
        )
        followUpButton.configuration = fuCfg
        followUpButton.addTarget(self, action: #selector(tappedFollowUp), for: .touchUpInside)

        var cancelCfg = UIButton.Configuration.tinted()
        cancelCfg.cornerStyle = .capsule
        cancelCfg.buttonSize = .mini
        cancelCfg.baseForegroundColor = WovraTheme.danger
        cancelCfg.baseBackgroundColor = WovraTheme.danger
        cancelCfg.background.backgroundInsets = NSDirectionalEdgeInsets(top: 8, leading: 0, bottom: 8, trailing: 0)
        cancelCfg.image = UIImage(systemName: "xmark", withConfiguration: UIImage.SymbolConfiguration(pointSize: 9.5, weight: .bold))
        cancelCfg.imagePadding = 4
        cancelCfg.contentInsets = NSDirectionalEdgeInsets(top: 13, leading: 11, bottom: 13, trailing: 11)
        cancelCfg.attributedTitle = AttributedString(
            "取消",
            attributes: AttributeContainer([.font: UIFont.systemFont(ofSize: 11.5, weight: .semibold)])
        )
        cancelButton.configuration = cancelCfg
        cancelButton.addTarget(self, action: #selector(tappedCancel), for: .touchUpInside)

        durabilityCaption.font = .monospacedSystemFont(ofSize: 10.5, weight: .medium)
        durabilityCaption.textColor = WovraTheme.metaMuted
        durabilityCaption.text = "Outbox"

        let buttons = UIStackView(arrangedSubviews: [followUpButton, cancelButton, UIView(), durabilityCaption])
        buttons.axis = .horizontal
        buttons.alignment = .center
        buttons.spacing = 12
        buttons.translatesAutoresizingMaskIntoConstraints = false

        card.addSubview(headerRow)
        card.addSubview(bodyLabel)
        card.addSubview(buttons)

        NSLayoutConstraint.activate([
            card.topAnchor.constraint(equalTo: contentView.topAnchor, constant: 5),
            card.bottomAnchor.constraint(equalTo: contentView.bottomAnchor, constant: -5),
            card.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: 14),
            card.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -14),

            headerRow.topAnchor.constraint(equalTo: card.topAnchor, constant: 11),
            headerRow.leadingAnchor.constraint(equalTo: card.leadingAnchor, constant: 14),
            headerRow.trailingAnchor.constraint(equalTo: card.trailingAnchor, constant: -14),
            headerRow.heightAnchor.constraint(equalToConstant: 22),

            stateDot.widthAnchor.constraint(equalToConstant: 7),
            stateDot.heightAnchor.constraint(equalToConstant: 7),

            leftStack.leadingAnchor.constraint(equalTo: headerRow.leadingAnchor),
            leftStack.centerYAnchor.constraint(equalTo: headerRow.centerYAnchor),
            leftStack.trailingAnchor.constraint(lessThanOrEqualTo: statePill.leadingAnchor, constant: -8),

            statePill.trailingAnchor.constraint(equalTo: headerRow.trailingAnchor),
            statePill.centerYAnchor.constraint(equalTo: headerRow.centerYAnchor),
            statePill.heightAnchor.constraint(equalToConstant: 20),

            bodyLabel.topAnchor.constraint(equalTo: headerRow.bottomAnchor, constant: 8),
            bodyLabel.leadingAnchor.constraint(equalTo: card.leadingAnchor, constant: 14),
            bodyLabel.trailingAnchor.constraint(equalTo: card.trailingAnchor, constant: -14),

            followUpButton.heightAnchor.constraint(equalToConstant: 44),
            followUpButton.widthAnchor.constraint(greaterThanOrEqualToConstant: 60),
            cancelButton.heightAnchor.constraint(equalToConstant: 44),
            cancelButton.widthAnchor.constraint(greaterThanOrEqualToConstant: 60),

            buttons.topAnchor.constraint(greaterThanOrEqualTo: bodyLabel.bottomAnchor, constant: 2),
            buttons.leadingAnchor.constraint(equalTo: card.leadingAnchor, constant: 14),
            buttons.trailingAnchor.constraint(equalTo: card.trailingAnchor, constant: -14),
            buttons.bottomAnchor.constraint(equalTo: card.bottomAnchor, constant: -3),
            buttons.heightAnchor.constraint(equalToConstant: 44),
        ])

        leftStack.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        statePill.setContentCompressionResistancePriority(.required, for: .horizontal)

        updateBorderColor()
        registerForTraitChanges([UITraitUserInterfaceStyle.self]) { (self: BubbleCell, _) in
            self.updateBorderColor()
        }
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    private func updateBorderColor() {
        card.layer.borderColor = WovraTheme.pending.withAlphaComponent(0.30).resolvedColor(with: traitCollection).cgColor
    }

    func configure(with bubble: FfiPendingBubble) {
        let pillTitle: String
        let stateColor: UIColor
        switch bubble.state {
        case .saved:
            pillTitle = "  Saved · 已落盘  "
            stateColor = WovraTheme.pending
        case .sent:
            pillTitle = "  Sent · 待确认  "
            stateColor = WovraTheme.accent
        case .accepted:
            pillTitle = "  Accepted · 已接收  "
            stateColor = WovraTheme.online
        case .rejected:
            pillTitle = "  Rejected · 已拒绝  "
            stateColor = WovraTheme.danger
        case .withdrawn:
            pillTitle = "  Withdrawn · 已撤回  "
            stateColor = .secondaryLabel
        case .needsReview:
            pillTitle = "  NeedsReview · 需核查  "
            stateColor = WovraTheme.amber
        }

        stateDot.backgroundColor = stateColor
        statePill.text = pillTitle
        statePill.textColor = stateColor
        statePill.backgroundColor = stateColor.withAlphaComponent(0.15)

        let dep = bubble.dependsOn.map { " · dep:\($0)" } ?? ""
        taskLabel.text = "task:\(bubble.task)\(dep)"
        bodyLabel.attributedText = BlockHeightCache.attributedProse(bubble.text, color: .label)
        accessibilityIdentifier = "bubble-cell-\(bubble.commandId)"
    }

    @objc private func tappedFollowUp() { onFollowUp?() }
    @objc private func tappedCancel() { onCancel?() }
}
