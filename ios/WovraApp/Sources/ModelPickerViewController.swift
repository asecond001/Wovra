import UIKit

/// Model / Harness / Effort switcher sheet (`v2.catalog.list` → `v2.session.switch_runtime`).
final class ModelPickerViewController: UIViewController {
    private let workbenchService: WorkbenchService
    private let sessionId: String
    private var currentHarness: String
    private var currentModel: String?
    private var currentEffort: String?

    private let effortContainer = UIView()
    private let effortTitleLabel = UILabel()
    private let effortSegmented = UISegmentedControl()
    private let tableView = UITableView(frame: .zero, style: .insetGrouped)
    private let spinner = UIActivityIndicatorView(style: .medium)
    private let statusLabel = UILabel()

    private var catalog: V2RuntimeCatalog?
    private var sections: [(harness: V2HarnessDescriptor, models: [V2ModelDescriptor])] = []
    private var effortOptions: [String] = []
    private var selectedEffort: String?

    var onRuntimeSwitched: ((V2SwitchRuntimeResult) -> Void)?

    init(
        workbenchService: WorkbenchService,
        sessionId: String,
        currentHarness: String,
        currentModel: String?,
        currentEffort: String?
    ) {
        self.workbenchService = workbenchService
        self.sessionId = sessionId
        self.currentHarness = currentHarness
        self.currentModel = currentModel
        self.currentEffort = currentEffort
        self.selectedEffort = currentEffort
        super.init(nibName: nil, bundle: nil)
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "选择模型"
        view.backgroundColor = WovraTheme.canvas
        if let navBar = navigationController?.navigationBar {
            SceneDelegate.configureNavigationBarAppearance(navBar)
        }
        navigationItem.leftBarButtonItem = UIBarButtonItem(
            title: "关闭",
            style: .plain,
            target: self,
            action: #selector(tappedClose)
        )
        setupUI()
        if let cached = workbenchService.runtimeCatalog {
            applyCatalog(cached)
        }
        Task { @MainActor [weak self] in
            await self?.loadCatalog()
        }
    }

    private func setupUI() {
        effortContainer.backgroundColor = WovraTheme.surface
        effortContainer.layer.cornerRadius = 12
        effortContainer.layer.cornerCurve = .continuous
        effortContainer.isHidden = true
        effortContainer.translatesAutoresizingMaskIntoConstraints = false

        effortTitleLabel.text = "思考深度"
        effortTitleLabel.font = .systemFont(ofSize: 12, weight: .semibold)
        effortTitleLabel.textColor = .secondaryLabel
        effortTitleLabel.translatesAutoresizingMaskIntoConstraints = false

        effortSegmented.addTarget(self, action: #selector(effortChanged), for: .valueChanged)
        effortSegmented.translatesAutoresizingMaskIntoConstraints = false

        effortContainer.addSubview(effortTitleLabel)
        effortContainer.addSubview(effortSegmented)
        view.addSubview(effortContainer)

        tableView.backgroundColor = WovraTheme.canvas
        tableView.separatorColor = WovraTheme.hairline
        tableView.dataSource = self
        tableView.delegate = self
        tableView.register(UITableViewCell.self, forCellReuseIdentifier: "ModelCell")
        tableView.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(tableView)

        statusLabel.font = .systemFont(ofSize: 13)
        statusLabel.textColor = .secondaryLabel
        statusLabel.textAlignment = .center
        statusLabel.numberOfLines = 0
        statusLabel.isHidden = true
        statusLabel.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(statusLabel)

        spinner.hidesWhenStopped = true
        spinner.color = WovraTheme.accent
        spinner.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(spinner)

        NSLayoutConstraint.activate([
            effortContainer.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 10),
            effortContainer.leadingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.leadingAnchor, constant: 16),
            effortContainer.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -16),

            effortTitleLabel.topAnchor.constraint(equalTo: effortContainer.topAnchor, constant: 10),
            effortTitleLabel.leadingAnchor.constraint(equalTo: effortContainer.leadingAnchor, constant: 12),

            effortSegmented.topAnchor.constraint(equalTo: effortTitleLabel.bottomAnchor, constant: 8),
            effortSegmented.leadingAnchor.constraint(equalTo: effortContainer.leadingAnchor, constant: 12),
            effortSegmented.trailingAnchor.constraint(equalTo: effortContainer.trailingAnchor, constant: -12),
            effortSegmented.bottomAnchor.constraint(equalTo: effortContainer.bottomAnchor, constant: -10),

            tableView.topAnchor.constraint(equalTo: effortContainer.bottomAnchor, constant: 8),
            tableView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            tableView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            tableView.bottomAnchor.constraint(equalTo: view.bottomAnchor),

            statusLabel.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            statusLabel.centerYAnchor.constraint(equalTo: view.centerYAnchor),
            statusLabel.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 32),
            statusLabel.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -32),

            spinner.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            spinner.centerYAnchor.constraint(equalTo: view.centerYAnchor),
        ])
    }

    @MainActor
    private func loadCatalog() async {
        if catalog == nil {
            spinner.startAnimating()
        }
        statusLabel.isHidden = true
        do {
            let fetched = try await workbenchService.listCatalog()
            applyCatalog(fetched)
        } catch {
            let mapped = LiveFfiErrorMapper.map(error)
            if catalog == nil {
                statusLabel.text = "加载模型目录失败\n\(mapped.localizedDescription)"
                statusLabel.isHidden = false
            }
        }
        spinner.stopAnimating()
    }

    private func applyCatalog(_ cat: V2RuntimeCatalog) {
        catalog = cat
        var built: [(V2HarnessDescriptor, [V2ModelDescriptor])] = []
        for h in cat.harnesses {
            let avail = cat.models.filter { $0.harness == h.id && $0.available }
            if !avail.isEmpty {
                built.append((h, avail))
            }
        }
        sections = built

        let activeModelDesc = cat.models.first {
            $0.harness == currentHarness && $0.modelId == currentModel
        } ?? built.first?.1.first
        updateEffortControl(for: activeModelDesc)

        statusLabel.isHidden = !sections.isEmpty
        if sections.isEmpty {
            statusLabel.text = "暂无可用模型，请先在桌面端登录对应账号"
        }
        tableView.reloadData()
    }

    private func updateEffortControl(for model: V2ModelDescriptor?) {
        let levels = model?.effortLevels ?? []
        effortOptions = levels
        effortSegmented.removeAllSegments()
        if levels.isEmpty {
            effortContainer.isHidden = true
            return
        }
        effortContainer.isHidden = false
        for (idx, level) in levels.enumerated() {
            effortSegmented.insertSegment(withTitle: WorkbenchLogic.effortDisplayLabel(level), at: idx, animated: false)
        }
        let target = selectedEffort ?? model?.defaultEffort ?? levels.first
        if let target, let idx = levels.firstIndex(of: target) {
            effortSegmented.selectedSegmentIndex = idx
            selectedEffort = target
        } else {
            effortSegmented.selectedSegmentIndex = 0
            selectedEffort = levels.first
        }
    }

    @objc private func effortChanged() {
        let idx = effortSegmented.selectedSegmentIndex
        guard idx >= 0, idx < effortOptions.count else { return }
        selectedEffort = effortOptions[idx]
        if let model = currentModel {
            applySelection(harness: currentHarness, modelId: model, effort: selectedEffort)
        }
    }

    private func applySelection(harness: String, modelId: String, effort: String?) {
        spinner.startAnimating()
        Task { @MainActor [weak self] in
            guard let self else { return }
            do {
                let res = try await self.workbenchService.switchRuntime(
                    sessionId: self.sessionId,
                    harness: harness,
                    model: modelId,
                    effort: effort
                )
                self.currentHarness = res.session.harness
                self.currentModel = res.session.model
                self.currentEffort = res.session.effort
                self.selectedEffort = res.session.effort
                self.spinner.stopAnimating()
                self.onRuntimeSwitched?(res)
                self.dismiss(animated: true)
            } catch {
                self.spinner.stopAnimating()
                let mapped = LiveFfiErrorMapper.map(error)
                let alert = UIAlertController(
                    title: "切换模型失败",
                    message: mapped.localizedDescription,
                    preferredStyle: .alert
                )
                alert.addAction(UIAlertAction(title: "知道了", style: .default))
                self.present(alert, animated: true)
            }
        }
    }

    @objc private func tappedClose() {
        dismiss(animated: true)
    }
}

extension ModelPickerViewController: UITableViewDataSource, UITableViewDelegate {
    func numberOfSections(in tableView: UITableView) -> Int {
        sections.count
    }

    func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
        sections[section].harness.displayName
    }

    func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        sections[section].models.count
    }

    func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: "ModelCell", for: indexPath)
        cell.backgroundColor = WovraTheme.surface
        let model = sections[indexPath.section].models[indexPath.row]
        let isSelected = model.harness == currentHarness && model.modelId == currentModel

        var cfg = cell.defaultContentConfiguration()
        cfg.text = model.displayName
        cfg.textProperties.font = .systemFont(ofSize: 14, weight: isSelected ? .semibold : .regular)
        cfg.textProperties.color = isSelected ? WovraTheme.accent : .label

        var tags: [String] = []
        if model.supportsThinking { tags.append("思考") }
        if model.supportsVision { tags.append("视觉") }
        if !model.effortLevels.isEmpty {
            let def = model.defaultEffort.map(WorkbenchLogic.effortDisplayLabel) ?? ""
            tags.append(def.isEmpty ? "可调深度" : "默认 \(def)")
        }
        cfg.secondaryText = tags.isEmpty ? nil : tags.joined(separator: " · ")
        cfg.secondaryTextProperties.font = .systemFont(ofSize: 12)
        cfg.secondaryTextProperties.color = .secondaryLabel
        cell.contentConfiguration = cfg
        cell.accessoryType = isSelected ? .checkmark : .none
        cell.tintColor = WovraTheme.accent
        return cell
    }

    func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)
        let model = sections[indexPath.section].models[indexPath.row]
        let eff: String?
        if let sel = selectedEffort, model.effortLevels.contains(sel) {
            eff = sel
        } else {
            eff = model.defaultEffort ?? model.effortLevels.first
        }
        applySelection(harness: model.harness, modelId: model.modelId, effort: eff)
    }
}
