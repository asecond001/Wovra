import UIKit

/// Project Chooser & 「项目 → 对话」 hierarchy screen (Desktop Feature 1 parity).
/// - Bound to `initialIdentityGeneration` so stale reloads or identity changes dismiss immediately.
/// - Ranks projects with `上次` promoted (persisted per `(workspace, homeId, deviceId)`).
/// - Search across project names, paths, and conversation titles.
/// - Lists each project's conversations with worktree/branch badges, plus two clean action rows:
///   `新对话` and `在工作树中新建对话` (creating worktree BEFORE session to avoid orphan sessions).
final class ProjectChooserViewController: UIViewController {
    private let workbenchService: WorkbenchService
    private let syncCoordinator: SyncCoordinator
    private let initialIdentityGeneration: UInt64
    private let currentSessionId: String
    private let isStartupPresentation: Bool

    private let searchBar = UISearchBar()
    private let tableView = UITableView(frame: .zero, style: .insetGrouped)
    private let refreshControl = UIRefreshControl()
    private let emptyContainer = UIStackView()
    private let emptyLabel = UILabel()
    private let emptyActionsStack = UIStackView()
    private let retryButton = UIButton(type: .system)
    private let detailsButton = UIButton(type: .system)
    private let spinner = UIActivityIndicatorView(style: .medium)

    private var rankedProjects: [WorkbenchLogic.RankedProject] = []
    private var filteredProjects: [WorkbenchLogic.RankedProject] = []
    private var sessionsByProject: [String: [V2Session]] = [:]
    private var expandedProjectIds: Set<String> = []
    private var searchQuery: String = ""
    private var fallbackAuthorizedSessions: [String] = []
    private var rawErrorDetail: String?
    private var reloadTask: Task<Void, Never>?

    var onSelectSession: ((_ project: V2Project?, _ session: V2Session?, _ sessionId: String) -> Void)?

    init(
        workbenchService: WorkbenchService,
        syncCoordinator: SyncCoordinator,
        currentSessionId: String,
        isStartupPresentation: Bool = false
    ) {
        self.workbenchService = workbenchService
        self.syncCoordinator = syncCoordinator
        self.initialIdentityGeneration = syncCoordinator.identityGeneration
        self.currentSessionId = currentSessionId
        self.isStartupPresentation = isStartupPresentation
        super.init(nibName: nil, bundle: nil)
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    deinit {
        reloadTask?.cancel()
    }

    private var isIdentityValid: Bool {
        syncCoordinator.identityGeneration == initialIdentityGeneration && !syncCoordinator.isRevoked
    }

    @MainActor
    private func dismissForStaleIdentity() {
        reloadTask?.cancel()
        reloadTask = nil
        rankedProjects.removeAll()
        filteredProjects.removeAll()
        sessionsByProject.removeAll()
        fallbackAuthorizedSessions.removeAll()
        tableView.reloadData()
        dismiss(animated: false)
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "选择项目"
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
        navigationItem.rightBarButtonItem = UIBarButtonItem(
            image: UIImage(systemName: "arrow.clockwise"),
            style: .plain,
            target: self,
            action: #selector(tappedRefresh)
        )

        setupUI()
        applySnapshotFromCache()
        startReload()
    }

    private func setupUI() {
        searchBar.placeholder = "搜索项目或对话"
        searchBar.searchBarStyle = .minimal
        searchBar.delegate = self
        searchBar.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(searchBar)

        tableView.backgroundColor = WovraTheme.canvas
        tableView.separatorColor = WovraTheme.hairline
        tableView.keyboardDismissMode = .onDrag
        tableView.dataSource = self
        tableView.delegate = self
        tableView.register(UITableViewCell.self, forCellReuseIdentifier: "ConversationCell")
        tableView.translatesAutoresizingMaskIntoConstraints = false
        refreshControl.tintColor = WovraTheme.accent
        refreshControl.addTarget(self, action: #selector(tappedRefresh), for: .valueChanged)
        tableView.refreshControl = refreshControl
        view.addSubview(tableView)

        emptyLabel.font = .systemFont(ofSize: 14, weight: .regular)
        emptyLabel.textColor = .secondaryLabel
        emptyLabel.textAlignment = .center
        emptyLabel.numberOfLines = 0

        var retryCfg = UIButton.Configuration.tinted()
        retryCfg.cornerStyle = .capsule
        retryCfg.baseForegroundColor = WovraTheme.accent
        retryCfg.baseBackgroundColor = WovraTheme.accent
        retryCfg.title = "重试"
        retryButton.configuration = retryCfg
        retryButton.addTarget(self, action: #selector(tappedRefresh), for: .touchUpInside)

        var detailsCfg = UIButton.Configuration.plain()
        detailsCfg.baseForegroundColor = .secondaryLabel
        detailsCfg.title = "详情"
        detailsButton.configuration = detailsCfg
        detailsButton.addTarget(self, action: #selector(tappedErrorDetails), for: .touchUpInside)

        emptyActionsStack.axis = .horizontal
        emptyActionsStack.spacing = 12
        emptyActionsStack.alignment = .center
        emptyActionsStack.addArrangedSubview(retryButton)
        emptyActionsStack.addArrangedSubview(detailsButton)

        emptyContainer.axis = .vertical
        emptyContainer.spacing = 12
        emptyContainer.alignment = .center
        emptyContainer.isHidden = true
        emptyContainer.translatesAutoresizingMaskIntoConstraints = false
        emptyContainer.addArrangedSubview(emptyLabel)
        emptyContainer.addArrangedSubview(emptyActionsStack)
        view.addSubview(emptyContainer)

        spinner.hidesWhenStopped = true
        spinner.color = WovraTheme.accent
        spinner.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(spinner)

        NSLayoutConstraint.activate([
            searchBar.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 4),
            searchBar.leadingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.leadingAnchor, constant: 8),
            searchBar.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -8),

            tableView.topAnchor.constraint(equalTo: searchBar.bottomAnchor, constant: 2),
            tableView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            tableView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            tableView.bottomAnchor.constraint(equalTo: view.bottomAnchor),

            emptyContainer.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            emptyContainer.centerYAnchor.constraint(equalTo: view.centerYAnchor),
            emptyContainer.leadingAnchor.constraint(greaterThanOrEqualTo: view.leadingAnchor, constant: 32),
            emptyContainer.trailingAnchor.constraint(lessThanOrEqualTo: view.trailingAnchor, constant: -32),

            spinner.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            spinner.centerYAnchor.constraint(equalTo: view.centerYAnchor),
        ])
    }

    private func startReload() {
        reloadTask?.cancel()
        reloadTask = Task { @MainActor [weak self] in
            await self?.reloadFromHome()
        }
    }

    private func applySnapshotFromCache() {
        guard isIdentityValid else {
            dismissForStaleIdentity()
            return
        }
        let owner = syncCoordinator.activeOwner
        let lastProj = workbenchService.lastProjectId(for: owner)
        rankedProjects = WorkbenchLogic.rankStartupProjects(
            projects: workbenchService.projects,
            sessions: workbenchService.sessions,
            lastProjectId: lastProj
        )

        var grouped: [String: [V2Session]] = [:]
        for s in workbenchService.sessions where !s.archived {
            grouped[s.projectId, default: []].append(s)
        }
        for key in grouped.keys {
            grouped[key]?.sort { a, b in
                max(a.lastTurnAtMs ?? 0, a.updatedAtMs) > max(b.lastTurnAtMs ?? 0, b.updatedAtMs)
            }
        }
        sessionsByProject = grouped

        if expandedProjectIds.isEmpty {
            if let activeProj = workbenchService.project(forSessionId: currentSessionId) {
                expandedProjectIds.insert(activeProj.projectId)
            } else if let first = rankedProjects.first {
                expandedProjectIds.insert(first.project.projectId)
            }
        }

        if rankedProjects.isEmpty {
            fallbackAuthorizedSessions = syncCoordinator.authorizedSessions
        } else {
            fallbackAuthorizedSessions = []
        }

        applyFilter()
    }

    private func applyFilter() {
        let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if q.isEmpty {
            filteredProjects = rankedProjects
        } else {
            filteredProjects = rankedProjects.filter { ranked in
                if ranked.project.name.lowercased().contains(q)
                    || ranked.project.repoPath.lowercased().contains(q)
                    || (ranked.project.defaultBranch?.lowercased().contains(q) ?? false) {
                    return true
                }
                let projSessions = sessionsByProject[ranked.project.projectId] ?? []
                return projSessions.contains { s in
                    s.title.lowercased().contains(q) || (s.branchName?.lowercased().contains(q) ?? false)
                }
            }
        }

        if filteredProjects.isEmpty && fallbackAuthorizedSessions.isEmpty {
            emptyContainer.isHidden = false
            if rawErrorDetail != nil {
                emptyLabel.text = "无法加载项目"
                emptyActionsStack.isHidden = false
                detailsButton.isHidden = false
            } else if !q.isEmpty {
                emptyLabel.text = "未找到匹配的项目或对话"
                emptyActionsStack.isHidden = true
            } else {
                emptyLabel.text = "暂无项目"
                emptyActionsStack.isHidden = false
                detailsButton.isHidden = true
            }
        } else {
            emptyContainer.isHidden = true
        }
        tableView.reloadData()
    }

    @MainActor
    private func reloadFromHome() async {
        guard isIdentityValid else {
            dismissForStaleIdentity()
            return
        }
        if rankedProjects.isEmpty {
            spinner.startAnimating()
        }
        rawErrorDetail = nil
        do {
            _ = try await workbenchService.refreshProjectsAndSessions()
            guard !Task.isCancelled else { return }
            guard isIdentityValid else {
                dismissForStaleIdentity()
                return
            }
            applySnapshotFromCache()
        } catch is CancellationError {
            return
        } catch {
            guard !Task.isCancelled else { return }
            guard isIdentityValid else {
                dismissForStaleIdentity()
                return
            }
            let mapped = LiveFfiErrorMapper.map(error)
            rawErrorDetail = mapped.localizedDescription
            applySnapshotFromCache()
        }
        spinner.stopAnimating()
        refreshControl.endRefreshing()
    }

    @objc private func tappedClose() {
        reloadTask?.cancel()
        dismiss(animated: true)
    }

    @objc private func tappedRefresh() {
        startReload()
    }

    @objc private func tappedErrorDetails() {
        guard let detail = rawErrorDetail else { return }
        let alert = UIAlertController(title: "详情", message: detail, preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: "关闭", style: .default))
        present(alert, animated: true)
    }

    private func openProjectDefaultSession(_ project: V2Project) {
        guard isIdentityValid else {
            dismissForStaleIdentity()
            return
        }
        let owner = syncCoordinator.activeOwner
        let lastMap = workbenchService.lastSessionMap(for: owner)
        if let target = WorkbenchLogic.pickTargetSessionForProject(
            projectId: project.projectId,
            sessions: workbenchService.sessions,
            lastSessionIdByProject: lastMap
        ) {
            select(project: project, session: target)
        } else {
            createNewConversation(in: project, inWorktree: false)
        }
    }

    private func select(project: V2Project?, session: V2Session?, fallbackSessionId: String? = nil) {
        guard isIdentityValid else {
            dismissForStaleIdentity()
            return
        }
        let owner = syncCoordinator.activeOwner
        if let project {
            workbenchService.setLastProjectId(project.projectId, for: owner)
            if let session {
                workbenchService.setLastSessionId(session.sessionId, projectId: project.projectId, for: owner)
            }
        }
        let sid = session?.sessionId ?? fallbackSessionId ?? currentSessionId
        reloadTask?.cancel()
        onSelectSession?(project, session, sid)
        dismiss(animated: true)
    }

    private func createNewConversation(in project: V2Project, inWorktree: Bool) {
        guard isIdentityValid else {
            dismissForStaleIdentity()
            return
        }
        if inWorktree {
            promptCreateWorktreeConversation(in: project)
            return
        }
        let alert = UIAlertController(title: "新对话", message: "项目：\(project.name)", preferredStyle: .alert)
        alert.addTextField { tf in
            tf.placeholder = "对话标题"
        }
        alert.addAction(UIAlertAction(title: "取消", style: .cancel))
        alert.addAction(UIAlertAction(title: "创建", style: .default) { [weak self] _ in
            let titleText = alert.textFields?.first?.text
            Task { @MainActor [weak self] in
                guard let self else { return }
                guard self.isIdentityValid else {
                    self.dismissForStaleIdentity()
                    return
                }
                do {
                    let created = try await self.workbenchService.createSession(
                        projectId: project.projectId,
                        title: titleText
                    )
                    guard self.isIdentityValid else {
                        self.dismissForStaleIdentity()
                        return
                    }
                    self.select(project: project, session: created)
                } catch {
                    guard self.isIdentityValid else {
                        self.dismissForStaleIdentity()
                        return
                    }
                    self.showErrorAlert(title: "无法创建对话", error: error)
                }
            }
        })
        present(alert, animated: true)
    }

    /// Creates the Git worktree FIRST before creating the conversation so branch/git errors
    /// never leave behind orphaned conversations.
    private func promptCreateWorktreeConversation(in project: V2Project) {
        guard isIdentityValid else {
            dismissForStaleIdentity()
            return
        }
        let alert = UIAlertController(
            title: "在工作树中新建对话",
            message: "项目：\(project.name)",
            preferredStyle: .alert
        )
        alert.addTextField { tf in
            tf.placeholder = "分支名"
            tf.autocapitalizationType = .none
            tf.autocorrectionType = .no
        }
        alert.addTextField { tf in
            tf.placeholder = "基础分支（默认 \(project.defaultBranch ?? "HEAD")）"
            tf.autocapitalizationType = .none
            tf.autocorrectionType = .no
        }
        alert.addTextField { tf in
            tf.placeholder = "对话标题"
        }
        alert.addAction(UIAlertAction(title: "取消", style: .cancel))
        alert.addAction(UIAlertAction(title: "创建", style: .default) { [weak self] _ in
            let branch = alert.textFields?[0].text?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let base = alert.textFields?[1].text?.trimmingCharacters(in: .whitespacesAndNewlines)
            let customTitle = alert.textFields?[2].text?.trimmingCharacters(in: .whitespacesAndNewlines)
            if let err = WorkbenchLogic.validateBranchName(branch) {
                self?.showErrorMessage(title: "分支名无效", message: err)
                return
            }
            Task { @MainActor [weak self] in
                guard let self else { return }
                guard self.isIdentityValid else {
                    self.dismissForStaleIdentity()
                    return
                }
                do {
                    // Step 1: Create worktree first without session so failure never leaves orphan sessions.
                    let wtRes = try await self.workbenchService.createWorktree(
                        projectId: project.projectId,
                        branchName: branch,
                        baseRef: (base?.isEmpty == false) ? base : nil,
                        createBranch: true,
                        sessionId: nil
                    )
                    guard self.isIdentityValid else {
                        self.dismissForStaleIdentity()
                        return
                    }
                    // Step 2: Create conversation and bind to the created worktree.
                    let session = try await self.workbenchService.createSession(
                        projectId: project.projectId,
                        title: (customTitle?.isEmpty == false) ? customTitle : branch,
                        branchName: branch
                    )
                    guard self.isIdentityValid else {
                        self.dismissForStaleIdentity()
                        return
                    }
                    let bound = try await self.workbenchService.bindSessionWorktree(
                        sessionId: session.sessionId,
                        worktreePath: wtRes.worktree.path
                    )
                    guard self.isIdentityValid else {
                        self.dismissForStaleIdentity()
                        return
                    }
                    self.select(project: project, session: bound.session)
                } catch {
                    guard self.isIdentityValid else {
                        self.dismissForStaleIdentity()
                        return
                    }
                    self.showErrorAlert(title: "无法创建工作树对话", error: error)
                }
            }
        })
        present(alert, animated: true)
    }

    private func showErrorAlert(title: String, error: Error) {
        let mapped = LiveFfiErrorMapper.map(error)
        let alert = UIAlertController(title: title, message: "请检查连接或权限后重试", preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: "详情", style: .default) { [weak self] _ in
            self?.showErrorMessage(title: "详情", message: mapped.localizedDescription)
        })
        alert.addAction(UIAlertAction(title: "关闭", style: .cancel))
        present(alert, animated: true)
    }

    private func showErrorMessage(title: String, message: String) {
        let alert = UIAlertController(title: title, message: message, preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: "关闭", style: .default))
        present(alert, animated: true)
    }
}

extension ProjectChooserViewController: UISearchBarDelegate {
    func searchBar(_ searchBar: UISearchBar, textDidChange searchText: String) {
        searchQuery = searchText
        applyFilter()
    }

    func searchBarSearchButtonClicked(_ searchBar: UISearchBar) {
        searchBar.resignFirstResponder()
    }
}

extension ProjectChooserViewController: UITableViewDataSource, UITableViewDelegate {
    private var isFallbackMode: Bool {
        filteredProjects.isEmpty && !fallbackAuthorizedSessions.isEmpty
    }

    func numberOfSections(in tableView: UITableView) -> Int {
        if isFallbackMode { return 1 }
        return filteredProjects.count
    }

    func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        if isFallbackMode {
            return fallbackAuthorizedSessions.count
        }
        let ranked = filteredProjects[section]
        let expanded = expandedProjectIds.contains(ranked.project.projectId) || !searchQuery.isEmpty
        if !expanded {
            return 1 // Project header row only
        }
        let list = visibleSessions(for: ranked.project.projectId)
        return 1 + list.count + 2 // header + conversations + "新对话" + "在工作树中新建对话"
    }

    private func visibleSessions(for projectId: String) -> [V2Session] {
        let list = sessionsByProject[projectId] ?? []
        let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return list }
        let matching = list.filter {
            $0.title.lowercased().contains(q) || ($0.branchName?.lowercased().contains(q) ?? false)
        }
        return matching.isEmpty ? list : matching
    }

    func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: "ConversationCell", for: indexPath)
        cell.backgroundColor = WovraTheme.surface
        cell.accessoryView = nil
        cell.accessoryType = .none

        if isFallbackMode {
            let sid = fallbackAuthorizedSessions[indexPath.row]
            var cfg = cell.defaultContentConfiguration()
            cfg.text = sid
            cfg.textProperties.font = .systemFont(ofSize: 14, weight: sid == currentSessionId ? .semibold : .regular)
            cfg.image = UIImage(systemName: "bubble.left")
            cfg.imageProperties.tintColor = sid == currentSessionId ? WovraTheme.accent : .secondaryLabel
            cell.contentConfiguration = cfg
            cell.accessoryType = sid == currentSessionId ? .checkmark : .none
            return cell
        }

        let ranked = filteredProjects[indexPath.section]
        let project = ranked.project
        let sessions = visibleSessions(for: project.projectId)
        let expanded = expandedProjectIds.contains(project.projectId) || !searchQuery.isEmpty

        // Row 0: Project header row
        if indexPath.row == 0 {
            var cfg = cell.defaultContentConfiguration()
            var titleParts = [project.name]
            if ranked.isLastOpened {
                titleParts.append("上次")
            }
            cfg.text = titleParts.joined(separator: "  ·  ")
            cfg.textProperties.font = .systemFont(ofSize: 15, weight: .semibold)
            cfg.textProperties.color = .label

            var metaParts: [String] = []
            let shortPath = WorkbenchLogic.shortenProjectPath(project.repoPath)
            if !shortPath.isEmpty { metaParts.append(shortPath) }
            if let br = project.defaultBranch, !br.isEmpty { metaParts.append(br) }
            metaParts.append("\(ranked.sessionCount) 个对话")
            cfg.secondaryText = metaParts.joined(separator: " · ")
            cfg.secondaryTextProperties.font = .systemFont(ofSize: 12, weight: .regular)
            cfg.secondaryTextProperties.color = .secondaryLabel
            cfg.secondaryTextProperties.lineBreakMode = .byTruncatingMiddle

            let iconName = project.isHighSensitivity ? "lock.fill" : "folder.fill"
            cfg.image = UIImage(systemName: iconName)
            cfg.imageProperties.tintColor = project.isHighSensitivity ? WovraTheme.amber : WovraTheme.accent
            cell.contentConfiguration = cfg

            let chevron = UIImageView(
                image: UIImage(
                    systemName: expanded ? "chevron.down" : "chevron.right",
                    withConfiguration: UIImage.SymbolConfiguration(pointSize: 12, weight: .semibold)
                )
            )
            chevron.tintColor = .tertiaryLabel
            cell.accessoryView = chevron
            return cell
        }

        // Action row 1: "新对话"
        if indexPath.row == 1 + sessions.count {
            var cfg = cell.defaultContentConfiguration()
            cfg.text = "新对话"
            cfg.textProperties.font = .systemFont(ofSize: 14, weight: .medium)
            cfg.textProperties.color = WovraTheme.accent
            cfg.image = UIImage(systemName: "plus.circle")
            cfg.imageProperties.tintColor = WovraTheme.accent
            cfg.directionalLayoutMargins = NSDirectionalEdgeInsets(top: 8, leading: 26, bottom: 8, trailing: 16)
            cell.contentConfiguration = cfg
            return cell
        }

        // Action row 2: "在工作树中新建对话"
        if indexPath.row == 2 + sessions.count {
            var cfg = cell.defaultContentConfiguration()
            cfg.text = "在工作树中新建对话"
            cfg.textProperties.font = .systemFont(ofSize: 14, weight: .medium)
            cfg.textProperties.color = WovraTheme.accent
            cfg.image = UIImage(systemName: "arrow.triangle.branch")
            cfg.imageProperties.tintColor = WovraTheme.accent
            cfg.directionalLayoutMargins = NSDirectionalEdgeInsets(top: 8, leading: 26, bottom: 8, trailing: 16)
            cell.contentConfiguration = cfg
            return cell
        }

        // Conversation row
        let session = sessions[indexPath.row - 1]
        let isCurrent = session.sessionId == currentSessionId
        var cfg = cell.defaultContentConfiguration()
        cfg.text = session.title.isEmpty ? "未命名对话" : session.title
        cfg.textProperties.font = .systemFont(ofSize: 14, weight: isCurrent ? .semibold : .regular)
        cfg.textProperties.color = isCurrent ? WovraTheme.accent : .label

        var subParts: [String] = []
        if let br = session.branchName, !br.isEmpty {
            subParts.append(session.isWorktreeBound ? "工作树 · \(br)" : br)
        } else if session.isWorktreeBound {
            subParts.append("工作树")
        }
        if let model = session.model, !model.isEmpty {
            subParts.append(model)
        }
        cfg.secondaryText = subParts.isEmpty ? nil : subParts.joined(separator: " · ")
        cfg.secondaryTextProperties.font = .systemFont(ofSize: 12)
        cfg.secondaryTextProperties.color = .secondaryLabel
        cfg.image = UIImage(systemName: session.isWorktreeBound ? "arrow.triangle.branch" : "bubble.left")
        cfg.imageProperties.tintColor = isCurrent ? WovraTheme.accent : .secondaryLabel
        cfg.directionalLayoutMargins = NSDirectionalEdgeInsets(top: 8, leading: 26, bottom: 8, trailing: 16)
        cell.contentConfiguration = cfg
        cell.accessoryType = isCurrent ? .checkmark : .none
        cell.tintColor = WovraTheme.accent
        return cell
    }

    func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)

        guard isIdentityValid else {
            dismissForStaleIdentity()
            return
        }

        if isFallbackMode {
            let sid = fallbackAuthorizedSessions[indexPath.row]
            select(project: nil, session: nil, fallbackSessionId: sid)
            return
        }

        let ranked = filteredProjects[indexPath.section]
        let project = ranked.project
        let sessions = visibleSessions(for: project.projectId)

        if indexPath.row == 0 {
            if isStartupPresentation && !expandedProjectIds.contains(project.projectId) {
                openProjectDefaultSession(project)
                return
            }
            if expandedProjectIds.contains(project.projectId) {
                expandedProjectIds.remove(project.projectId)
            } else {
                expandedProjectIds.insert(project.projectId)
            }
            tableView.reloadSections(IndexSet(integer: indexPath.section), with: .automatic)
            return
        }

        if indexPath.row == 1 + sessions.count {
            createNewConversation(in: project, inWorktree: false)
            return
        }

        if indexPath.row == 2 + sessions.count {
            createNewConversation(in: project, inWorktree: true)
            return
        }

        let session = sessions[indexPath.row - 1]
        select(project: project, session: session)
    }
}
