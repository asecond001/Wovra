import UIKit
import SafariServices

/// Git Worktrees, Git Actions, and GitHub Workflows sheet (Desktop Feature 2 parity).
/// - Bound to `initialIdentityGeneration` + monotonic `reloadSeq` so stale reloads or identity
///   switches never overwrite state.
/// - Strictly enforces Safety Rule #9 explicit confirmations for worktree removal, push, PR create
///   with push, and PR merge (with mandatory 40-char `head_sha`).
/// - Anchors all `.actionSheet` alerts for iPad popover safety.
final class GitGithubViewController: UIViewController {
    private enum Segment: Int, CaseIterable {
        case commitSync = 0
        case worktrees = 1
        case github = 2

        var title: String {
            switch self {
            case .commitSync: return "提交与同步"
            case .worktrees: return "工作树与分支"
            case .github: return "GitHub"
            }
        }
    }

    private let workbenchService: WorkbenchService
    private let syncCoordinator: SyncCoordinator
    private let initialIdentityGeneration: UInt64
    private let project: V2Project
    private var session: V2Session?
    private let sessionId: String

    private let segmentedControl = UISegmentedControl(items: Segment.allCases.map(\.title))
    private let tableView = UITableView(frame: .zero, style: .insetGrouped)
    private let refreshControl = UIRefreshControl()
    private let spinner = UIActivityIndicatorView(style: .medium)

    private var gitSnapshot: V2GitSnapshot?
    private var worktrees: [V2GitWorktree] = []
    private var branchesResult: V2GitBranchesResult?
    private var githubStatus: V2GithubStatus?
    private var pullRequests: [V2GithubPrSummary] = []
    private var issues: [V2GithubIssueSummary] = []

    private var commitMessage: String = ""
    private var stageAllChanges: Bool = true
    private var prStateFilter: String = "open"
    private var bannerError: String?
    private var bannerDetail: String?
    private var showErrorDetail: Bool = false

    private var reloadSeq: UInt64 = 0
    private var reloadTask: Task<Void, Never>?

    var onSessionUpdated: ((V2Session) -> Void)?
    var onInsertIssueReference: ((String) -> Void)?

    init(
        workbenchService: WorkbenchService,
        syncCoordinator: SyncCoordinator,
        project: V2Project,
        session: V2Session?,
        sessionId: String
    ) {
        self.workbenchService = workbenchService
        self.syncCoordinator = syncCoordinator
        self.initialIdentityGeneration = syncCoordinator.identityGeneration
        self.project = project
        self.session = session
        self.sessionId = sessionId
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
        dismiss(animated: false)
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "Git · \(project.name)"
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
        startReload()
    }

    private func setupUI() {
        segmentedControl.selectedSegmentIndex = 0
        segmentedControl.addTarget(self, action: #selector(segmentChanged), for: .valueChanged)
        segmentedControl.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(segmentedControl)

        tableView.backgroundColor = WovraTheme.canvas
        tableView.separatorColor = WovraTheme.hairline
        tableView.keyboardDismissMode = .onDrag
        tableView.dataSource = self
        tableView.delegate = self
        tableView.register(UITableViewCell.self, forCellReuseIdentifier: "BasicCell")
        tableView.translatesAutoresizingMaskIntoConstraints = false
        refreshControl.tintColor = WovraTheme.accent
        refreshControl.addTarget(self, action: #selector(tappedRefresh), for: .valueChanged)
        tableView.refreshControl = refreshControl
        view.addSubview(tableView)

        spinner.hidesWhenStopped = true
        spinner.color = WovraTheme.accent
        spinner.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(spinner)

        NSLayoutConstraint.activate([
            segmentedControl.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 10),
            segmentedControl.leadingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.leadingAnchor, constant: 16),
            segmentedControl.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -16),

            tableView.topAnchor.constraint(equalTo: segmentedControl.bottomAnchor, constant: 8),
            tableView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            tableView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            tableView.bottomAnchor.constraint(equalTo: view.bottomAnchor),

            spinner.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            spinner.centerYAnchor.constraint(equalTo: view.centerYAnchor),
        ])
    }

    private var activeSegment: Segment {
        Segment(rawValue: segmentedControl.selectedSegmentIndex) ?? .commitSync
    }

    private var currentBranchInfo: V2GitBranch? {
        branchesResult?.branches.first { $0.isCurrent }
    }

    private var activeBranchName: String {
        gitSnapshot?.branch ?? branchesResult?.current ?? session?.branchName ?? project.defaultBranch ?? "HEAD"
    }

    private var repoDisplayName: String {
        githubStatus?.repoSlug ?? project.name
    }

    private func startReload() {
        reloadTask?.cancel()
        reloadSeq &+= 1
        let seq = reloadSeq
        reloadTask = Task { @MainActor [weak self] in
            await self?.reloadAll(expectedSeq: seq)
        }
    }

    @MainActor
    private func reloadAll(expectedSeq: UInt64) async {
        guard isIdentityValid else {
            dismissForStaleIdentity()
            return
        }
        spinner.startAnimating()
        bannerError = nil
        bannerDetail = nil
        let sid = session?.sessionId
        do {
            async let statusTask = workbenchService.projectGitStatus(projectId: project.projectId, sessionId: sid)
            async let wtTask = workbenchService.listWorktrees(projectId: project.projectId)
            async let branchTask = workbenchService.listBranches(projectId: project.projectId, sessionId: sid)
            let (st, wts, brs) = try await (statusTask, wtTask, branchTask)
            guard !Task.isCancelled, expectedSeq == reloadSeq else { return }
            guard isIdentityValid else {
                dismissForStaleIdentity()
                return
            }
            gitSnapshot = st.git
            worktrees = wts
            branchesResult = brs
        } catch is CancellationError {
            return
        } catch {
            guard !Task.isCancelled, expectedSeq == reloadSeq else { return }
            guard isIdentityValid else {
                dismissForStaleIdentity()
                return
            }
            recordError(summary: "无法读取 Git 状态", error: error)
        }

        do {
            let gh = try await workbenchService.githubStatus(projectId: project.projectId, sessionId: sid)
            guard !Task.isCancelled, expectedSeq == reloadSeq else { return }
            guard isIdentityValid else {
                dismissForStaleIdentity()
                return
            }
            githubStatus = gh
            if gh.ghInstalled && gh.ghAuthenticated {
                async let prTask = workbenchService.listPullRequests(projectId: project.projectId, state: prStateFilter)
                async let issueTask = workbenchService.listIssues(projectId: project.projectId, state: "open")
                let (prRes, issueRes) = try await (prTask, issueTask)
                guard !Task.isCancelled, expectedSeq == reloadSeq else { return }
                guard isIdentityValid else {
                    dismissForStaleIdentity()
                    return
                }
                pullRequests = prRes.prs
                issues = issueRes.issues
            } else {
                pullRequests = []
                issues = []
            }
        } catch is CancellationError {
            return
        } catch {
            guard !Task.isCancelled, expectedSeq == reloadSeq else { return }
            guard isIdentityValid else {
                dismissForStaleIdentity()
                return
            }
            if activeSegment == .github {
                recordError(summary: "无法读取 GitHub 状态", error: error)
            }
        }

        guard expectedSeq == reloadSeq else { return }
        spinner.stopAnimating()
        refreshControl.endRefreshing()
        tableView.reloadData()
    }

    private func recordError(summary: String, error: Error) {
        let mapped = LiveFfiErrorMapper.map(error)
        bannerError = summary
        bannerDetail = mapped.localizedDescription
        showErrorDetail = false
    }

    @objc private func tappedClose() {
        reloadTask?.cancel()
        dismiss(animated: true)
    }

    @objc private func tappedRefresh() {
        startReload()
    }

    @objc private func segmentChanged() {
        tableView.reloadData()
    }

    private func presentActionSheet(
        _ sheet: UIAlertController,
        sourceView: UIView? = nil,
        sourceRect: CGRect? = nil
    ) {
        if let popover = sheet.popoverPresentationController {
            let anchorView = sourceView ?? view!
            popover.sourceView = anchorView
            popover.sourceRect = sourceRect ?? CGRect(x: anchorView.bounds.midX, y: anchorView.bounds.midY, width: 1, height: 1)
            popover.permittedArrowDirections = [.up, .down]
        }
        present(sheet, animated: true)
    }

    // MARK: - Git Actions

    private func promptCommit() {
        let alert = UIAlertController(
            title: "提交变更",
            message: "分支：\(activeBranchName)",
            preferredStyle: .alert
        )
        alert.addTextField { [weak self] tf in
            tf.placeholder = "提交说明"
            tf.text = self?.commitMessage
        }
        alert.addAction(UIAlertAction(title: "取消", style: .cancel))
        alert.addAction(UIAlertAction(title: "提交", style: .default) { [weak self] _ in
            guard let self else { return }
            let msg = alert.textFields?.first?.text ?? ""
            self.commitMessage = msg
            Task { @MainActor [weak self] in
                guard let self else { return }
                guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
                self.spinner.startAnimating()
                do {
                    let res = try await self.workbenchService.gitCommit(
                        projectId: self.project.projectId,
                        sessionId: self.session?.sessionId,
                        message: msg,
                        stageAll: self.stageAllChanges
                    )
                    guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
                    self.commitMessage = ""
                    self.gitSnapshot = res.git
                    self.spinner.stopAnimating()
                    self.startReload()
                } catch {
                    guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
                    self.spinner.stopAnimating()
                    self.showErrorAlert(title: "提交失败", error: error)
                }
            }
        })
        present(alert, animated: true)
    }

    private func confirmAndPush() {
        let targetRemote = WorkbenchLogic.resolvePushRemote(upstream: currentBranchInfo?.upstream)
        let payload = WorkbenchConfirmations.gitPush(
            repoName: repoDisplayName,
            branch: activeBranchName,
            remote: targetRemote,
            aheadCount: currentBranchInfo?.ahead
        )
        presentSafetyConfirmation(payload) { [weak self] in
            guard let self else { return }
            Task { @MainActor [weak self] in
                guard let self else { return }
                guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
                self.spinner.startAnimating()
                do {
                    let res = try await self.workbenchService.gitPush(
                        projectId: self.project.projectId,
                        sessionId: self.session?.sessionId,
                        remote: targetRemote,
                        setUpstream: true
                    )
                    guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
                    self.gitSnapshot = res.git
                    self.spinner.stopAnimating()
                    self.startReload()
                } catch {
                    guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
                    self.spinner.stopAnimating()
                    self.showErrorAlert(title: "推送失败", error: error)
                }
            }
        }
    }

    private func performPull() {
        spinner.startAnimating()
        Task { @MainActor [weak self] in
            guard let self else { return }
            guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
            do {
                let res = try await self.workbenchService.gitPull(
                    projectId: self.project.projectId,
                    sessionId: self.session?.sessionId
                )
                guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
                self.gitSnapshot = res.git
                self.spinner.stopAnimating()
                self.startReload()
            } catch {
                guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
                self.spinner.stopAnimating()
                self.showErrorAlert(title: "拉取失败", error: error)
            }
        }
    }

    // MARK: - Worktree & Branch Actions

    private func promptCreateWorktree() {
        let alert = UIAlertController(
            title: "新建工作树",
            message: "项目：\(project.name)",
            preferredStyle: .alert
        )
        alert.addTextField { tf in
            tf.placeholder = "新分支名"
            tf.autocapitalizationType = .none
            tf.autocorrectionType = .no
        }
        alert.addTextField { [weak self] tf in
            tf.placeholder = "基础分支（默认 \(self?.activeBranchName ?? "HEAD")）"
            tf.autocapitalizationType = .none
            tf.autocorrectionType = .no
        }
        alert.addAction(UIAlertAction(title: "取消", style: .cancel))
        alert.addAction(UIAlertAction(title: "创建", style: .default) { [weak self] _ in
            guard let self else { return }
            let branch = alert.textFields?[0].text?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let base = alert.textFields?[1].text?.trimmingCharacters(in: .whitespacesAndNewlines)
            if let err = WorkbenchLogic.validateBranchName(branch) {
                self.showNotice(title: "分支名无效", message: err)
                return
            }
            Task { @MainActor [weak self] in
                guard let self else { return }
                guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
                self.spinner.startAnimating()
                do {
                    let res = try await self.workbenchService.createWorktree(
                        projectId: self.project.projectId,
                        branchName: branch,
                        baseRef: (base?.isEmpty == false) ? base : nil,
                        createBranch: true,
                        sessionId: self.session?.sessionId
                    )
                    guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
                    if let updated = res.session {
                        self.session = updated
                        self.onSessionUpdated?(updated)
                    }
                    self.spinner.stopAnimating()
                    self.startReload()
                } catch {
                    guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
                    self.spinner.stopAnimating()
                    self.showErrorAlert(title: "创建工作树失败", error: error)
                }
            }
        })
        present(alert, animated: true)
    }

    private func presentWorktreeActions(_ wt: V2GitWorktree, sourceView: UIView?) {
        let sheet = UIAlertController(
            title: wt.branch ?? "游离 HEAD",
            message: WorkbenchLogic.shortenProjectPath(wt.path),
            preferredStyle: .actionSheet
        )
        if session != nil {
            let bindTitle = wt.isMain ? "切回主目录" : "切换到此工作树"
            sheet.addAction(UIAlertAction(title: bindTitle, style: .default) { [weak self] _ in
                self?.bindCurrentSession(to: wt.isMain ? nil : wt.path)
            })
        }
        if !wt.isMain && !wt.locked && !wt.isTeam {
            let isDirty = wt.dirty || wt.dirtyUnknown
            sheet.addAction(UIAlertAction(title: isDirty ? "强制删除工作树" : "删除工作树", style: .destructive) { [weak self] _ in
                self?.confirmRemoveWorktree(wt, force: isDirty, deleteBranch: false)
            })
            if wt.branch != nil {
                sheet.addAction(UIAlertAction(title: isDirty ? "强制删除工作树并删分支" : "删除工作树并删分支", style: .destructive) { [weak self] _ in
                    self?.confirmRemoveWorktree(wt, force: isDirty, deleteBranch: true)
                })
            }
        }
        sheet.addAction(UIAlertAction(title: "取消", style: .cancel))
        presentActionSheet(sheet, sourceView: sourceView)
    }

    private func bindCurrentSession(to worktreePath: String?) {
        guard let sid = session?.sessionId else { return }
        spinner.startAnimating()
        Task { @MainActor [weak self] in
            guard let self else { return }
            guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
            do {
                let res = try await self.workbenchService.bindSessionWorktree(sessionId: sid, worktreePath: worktreePath)
                guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
                self.session = res.session
                self.gitSnapshot = res.git
                self.onSessionUpdated?(res.session)
                self.spinner.stopAnimating()
                self.startReload()
            } catch {
                guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
                self.spinner.stopAnimating()
                self.showErrorAlert(title: "切换工作树失败", error: error)
            }
        }
    }

    private func confirmRemoveWorktree(_ wt: V2GitWorktree, force: Bool, deleteBranch: Bool) {
        let payload = WorkbenchConfirmations.worktreeRemove(
            repoName: project.name,
            worktree: wt,
            force: force,
            deleteBranch: deleteBranch
        )
        presentSafetyConfirmation(payload) { [weak self] in
            guard let self else { return }
            Task { @MainActor [weak self] in
                guard let self else { return }
                guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
                self.spinner.startAnimating()
                do {
                    _ = try await self.workbenchService.removeWorktree(
                        projectId: self.project.projectId,
                        worktreePath: wt.path,
                        force: force,
                        deleteBranch: deleteBranch
                    )
                    guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
                    self.spinner.stopAnimating()
                    self.startReload()
                } catch {
                    guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
                    self.spinner.stopAnimating()
                    self.showErrorAlert(title: "删除工作树失败", error: error)
                }
            }
        }
    }

    private func promptNewBranch() {
        let alert = UIAlertController(title: "新建分支", message: "当前：\(activeBranchName)", preferredStyle: .alert)
        alert.addTextField { tf in
            tf.placeholder = "新分支名"
            tf.autocapitalizationType = .none
            tf.autocorrectionType = .no
        }
        alert.addAction(UIAlertAction(title: "取消", style: .cancel))
        alert.addAction(UIAlertAction(title: "创建并切换", style: .default) { [weak self] _ in
            let name = alert.textFields?.first?.text?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            if let err = WorkbenchLogic.validateBranchName(name) {
                self?.showNotice(title: "分支名无效", message: err)
                return
            }
            self?.checkoutBranch(name, create: true)
        })
        present(alert, animated: true)
    }

    private func checkoutBranch(_ branch: String, create: Bool) {
        spinner.startAnimating()
        Task { @MainActor [weak self] in
            guard let self else { return }
            guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
            do {
                let res = try await self.workbenchService.gitCheckout(
                    projectId: self.project.projectId,
                    sessionId: self.session?.sessionId,
                    branch: branch,
                    create: create
                )
                guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
                self.gitSnapshot = res.git
                self.spinner.stopAnimating()
                self.startReload()
            } catch {
                guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
                self.spinner.stopAnimating()
                self.showErrorAlert(title: "切换分支失败", error: error)
            }
        }
    }

    // MARK: - GitHub Actions

    private func promptCreatePr() {
        let baseDefault = project.defaultBranch ?? "main"
        let alert = UIAlertController(
            title: "创建 PR",
            message: "\(activeBranchName) → \(baseDefault)",
            preferredStyle: .alert
        )
        alert.addTextField { tf in
            tf.placeholder = "PR 标题"
        }
        alert.addTextField { tf in
            tf.placeholder = "PR 描述"
        }
        alert.addTextField { tf in
            tf.placeholder = "目标分支（默认 \(baseDefault)）"
            tf.text = baseDefault
            tf.autocapitalizationType = .none
        }
        alert.addAction(UIAlertAction(title: "取消", style: .cancel))
        alert.addAction(UIAlertAction(title: "直接创建 PR", style: .default) { [weak self] _ in
            guard let self else { return }
            let title = alert.textFields?[0].text?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let body = alert.textFields?[1].text ?? ""
            let base = alert.textFields?[2].text?.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !title.isEmpty else {
                self.showNotice(title: "标题不能为空", message: "请输入 PR 标题")
                return
            }
            self.executeCreatePr(title: title, body: body, base: base, draft: false, pushFirst: false)
        })
        alert.addAction(UIAlertAction(title: "先推送当前分支并创建", style: .default) { [weak self] _ in
            guard let self else { return }
            let title = alert.textFields?[0].text?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let body = alert.textFields?[1].text ?? ""
            let base = alert.textFields?[2].text?.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !title.isEmpty else {
                self.showNotice(title: "标题不能为空", message: "请输入 PR 标题")
                return
            }
            let payload = WorkbenchConfirmations.prCreateWithPush(
                repoName: self.repoDisplayName,
                headBranch: self.activeBranchName,
                baseBranch: (base?.isEmpty == false) ? base! : baseDefault,
                title: title,
                isDraft: false
            )
            self.presentSafetyConfirmation(payload) { [weak self] in
                self?.executeCreatePr(title: title, body: body, base: base, draft: false, pushFirst: true)
            }
        })
        present(alert, animated: true)
    }

    private func executeCreatePr(title: String, body: String, base: String?, draft: Bool, pushFirst: Bool) {
        spinner.startAnimating()
        Task { @MainActor [weak self] in
            guard let self else { return }
            guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
            do {
                _ = try await self.workbenchService.createPullRequest(
                    projectId: self.project.projectId,
                    sessionId: self.session?.sessionId,
                    title: title,
                    body: body,
                    base: base,
                    draft: draft,
                    pushFirst: pushFirst
                )
                guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
                self.spinner.stopAnimating()
                self.startReload()
            } catch {
                guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
                self.spinner.stopAnimating()
                self.showErrorAlert(title: "创建 PR 失败", error: error)
            }
        }
    }

    private func presentPrActions(_ pr: V2GithubPrSummary, sourceView: UIView?) {
        let sheet = UIAlertController(
            title: "PR #\(pr.number) · \(pr.title)",
            message: "\(pr.headRef) → \(pr.baseRef)",
            preferredStyle: .actionSheet
        )
        sheet.addAction(UIAlertAction(title: "检出到工作树", style: .default) { [weak self] _ in
            self?.checkoutPrToWorktree(pr)
        })
        sheet.addAction(UIAlertAction(title: "查看检查", style: .default) { [weak self] _ in
            self?.showChecksForPr(pr)
        })
        if pr.state.uppercased() == "OPEN" {
            sheet.addAction(UIAlertAction(title: "合并 PR", style: .destructive) { [weak self] _ in
                self?.chooseMergeMethod(for: pr, sourceView: sourceView)
            })
        }
        if WorkbenchLogic.isSafeGitHubUrl(pr.url) {
            sheet.addAction(UIAlertAction(title: "打开", style: .default) { [weak self] _ in
                self?.openSafeGitHubUrl(pr.url)
            })
        }
        sheet.addAction(UIAlertAction(title: "取消", style: .cancel))
        presentActionSheet(sheet, sourceView: sourceView)
    }

    private func chooseMergeMethod(for pr: V2GithubPrSummary, sourceView: UIView?) {
        let sheet = UIAlertController(
            title: "合并方式 · PR #\(pr.number)",
            message: "\(pr.headRef) → \(pr.baseRef)",
            preferredStyle: .actionSheet
        )
        for method in V2GithubMergeMethod.allCases {
            sheet.addAction(UIAlertAction(title: method.displayLabel, style: .default) { [weak self] _ in
                self?.confirmMergePr(pr, method: method, deleteBranch: false)
            })
            sheet.addAction(UIAlertAction(title: "\(method.displayLabel) 并删分支", style: .destructive) { [weak self] _ in
                self?.confirmMergePr(pr, method: method, deleteBranch: true)
            })
        }
        sheet.addAction(UIAlertAction(title: "取消", style: .cancel))
        presentActionSheet(sheet, sourceView: sourceView)
    }

    private func confirmMergePr(_ pr: V2GithubPrSummary, method: V2GithubMergeMethod, deleteBranch: Bool) {
        do {
            let payload = try WorkbenchConfirmations.prMerge(
                repoName: repoDisplayName,
                pr: pr,
                method: method,
                deleteBranch: deleteBranch
            )
            guard let headSha = pr.headSha else { return }
            presentSafetyConfirmation(payload) { [weak self] in
                guard let self else { return }
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
                    self.spinner.startAnimating()
                    do {
                        _ = try await self.workbenchService.mergePullRequest(
                            projectId: self.project.projectId,
                            number: pr.number,
                            method: method,
                            deleteBranch: deleteBranch,
                            headSha: headSha
                        )
                        guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
                        self.spinner.stopAnimating()
                        self.startReload()
                    } catch {
                        guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
                        self.spinner.stopAnimating()
                        self.showErrorAlert(title: "合并 PR 失败", error: error)
                    }
                }
            }
        } catch {
            showErrorAlert(title: "无法合并 PR", error: error)
        }
    }

    private func checkoutPrToWorktree(_ pr: V2GithubPrSummary) {
        spinner.startAnimating()
        Task { @MainActor [weak self] in
            guard let self else { return }
            guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
            do {
                let res = try await self.workbenchService.checkoutPullRequest(
                    projectId: self.project.projectId,
                    number: pr.number,
                    asWorktree: true,
                    sessionId: self.session?.sessionId
                )
                guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
                if let updated = res.session {
                    self.session = updated
                    self.onSessionUpdated?(updated)
                }
                self.spinner.stopAnimating()
                self.startReload()
            } catch {
                guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
                self.spinner.stopAnimating()
                self.showErrorAlert(title: "检出 PR 失败", error: error)
            }
        }
    }

    private func showChecksForPr(_ pr: V2GithubPrSummary) {
        spinner.startAnimating()
        Task { @MainActor [weak self] in
            guard let self else { return }
            guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
            do {
                let res = try await self.workbenchService.getChecks(
                    projectId: self.project.projectId,
                    prNumber: pr.number,
                    sessionId: self.session?.sessionId
                )
                guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
                self.spinner.stopAnimating()
                let summaryLine = "通过 \(res.summary.passed) · 失败 \(res.summary.failed) · 进行中 \(res.summary.pending)"
                let lines = res.checks.prefix(20).map { c in
                    let label = WorkbenchLogic.checkConclusionDisplayLabel(status: c.status, conclusion: c.conclusion)
                    return "\(c.name) · \(label)"
                }
                let body = ([summaryLine] + lines).joined(separator: "\n")
                self.showNotice(title: "PR #\(pr.number) 检查结果", message: body)
            } catch {
                guard self.isIdentityValid else { self.dismissForStaleIdentity(); return }
                self.spinner.stopAnimating()
                self.showErrorAlert(title: "获取检查失败", error: error)
            }
        }
    }

    private func presentIssueActions(_ issue: V2GithubIssueSummary, sourceView: UIView?) {
        let sheet = UIAlertController(
            title: "议题 #\(issue.number)",
            message: issue.title,
            preferredStyle: .actionSheet
        )
        sheet.addAction(UIAlertAction(title: "引用到对话", style: .default) { [weak self] _ in
            guard let self, self.isIdentityValid else { return }
            self.onInsertIssueReference?("#\(issue.number) \(issue.title)")
            self.dismiss(animated: true)
        })
        if WorkbenchLogic.isSafeGitHubUrl(issue.url) {
            sheet.addAction(UIAlertAction(title: "打开", style: .default) { [weak self] _ in
                self?.openSafeGitHubUrl(issue.url)
            })
        }
        sheet.addAction(UIAlertAction(title: "取消", style: .cancel))
        presentActionSheet(sheet, sourceView: sourceView)
    }

    private func openSafeGitHubUrl(_ rawUrl: String) {
        guard WorkbenchLogic.isSafeGitHubUrl(rawUrl), let url = URL(string: rawUrl) else {
            showNotice(title: "链接无效", message: "仅支持打开 GitHub 链接")
            return
        }
        let safari = SFSafariViewController(url: url)
        present(safari, animated: true)
    }

    // MARK: - Alerts

    private func presentSafetyConfirmation(_ payload: SafetyConfirmationPayload, onConfirm: @escaping () -> Void) {
        let alert = UIAlertController(title: payload.title, message: payload.message, preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: "取消", style: .cancel))
        alert.addAction(UIAlertAction(
            title: payload.confirmActionTitle,
            style: payload.isDestructive ? .destructive : .default
        ) { _ in
            onConfirm()
        })
        present(alert, animated: true)
    }

    private func showNotice(title: String, message: String) {
        let alert = UIAlertController(title: title, message: message, preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: "关闭", style: .default))
        present(alert, animated: true)
    }

    private func showErrorAlert(title: String, error: Error) {
        let mapped = LiveFfiErrorMapper.map(error)
        let alert = UIAlertController(title: title, message: "操作未完成，可查看详情了解原因", preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: "详情", style: .default) { [weak self] _ in
            self?.showNotice(title: "详情", message: mapped.localizedDescription)
        })
        alert.addAction(UIAlertAction(title: "关闭", style: .cancel))
        present(alert, animated: true)
    }
}

extension GitGithubViewController: UITableViewDataSource, UITableViewDelegate {
    func numberOfSections(in tableView: UITableView) -> Int {
        switch activeSegment {
        case .commitSync:
            return (bannerError != nil ? 1 : 0) + 3
        case .worktrees:
            return 2
        case .github:
            return 3
        }
    }

    func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
        switch activeSegment {
        case .commitSync:
            let offset = bannerError != nil ? 1 : 0
            if offset == 1 && section == 0 { return "提示" }
            switch section - offset {
            case 0: return "当前分支"
            case 1: return "提交与同步"
            case 2: return "变更文件 (\(gitSnapshot?.totalDirtyCount ?? 0))"
            default: return nil
            }
        case .worktrees:
            return section == 0 ? "工作树" : "本地分支"
        case .github:
            switch section {
            case 0: return "当前分支 PR"
            case 1: return "PR 列表"
            case 2: return "议题"
            default: return nil
            }
        }
    }

    func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        switch activeSegment {
        case .commitSync:
            let offset = bannerError != nil ? 1 : 0
            if offset == 1 && section == 0 { return 1 }
            switch section - offset {
            case 0: return 1
            case 1: return 4 // stageAll switch, commit, push, pull
            case 2:
                let count = (gitSnapshot?.changedFiles.count ?? 0) + (gitSnapshot?.untrackedFiles?.count ?? 0)
                return max(1, min(count, 30))
            default: return 0
            }
        case .worktrees:
            if section == 0 { return worktrees.count + 1 }
            let localBranches = (branchesResult?.branches ?? []).filter { !$0.isRemote }
            return localBranches.count + 1
        case .github:
            switch section {
            case 0:
                if let gh = githubStatus, (!gh.ghInstalled || !gh.ghAuthenticated) { return 1 }
                return githubStatus?.currentPr != nil ? 2 : 1
            case 1: return max(1, pullRequests.count)
            case 2: return max(1, issues.count)
            default: return 0
            }
        }
    }

    func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: "BasicCell", for: indexPath)
        cell.backgroundColor = WovraTheme.surface
        cell.accessoryView = nil
        cell.accessoryType = .none

        switch activeSegment {
        case .commitSync:
            let offset = bannerError != nil ? 1 : 0
            if offset == 1 && indexPath.section == 0 {
                var cfg = cell.defaultContentConfiguration()
                cfg.text = bannerError
                cfg.textProperties.color = WovraTheme.danger
                cfg.secondaryText = showErrorDetail ? bannerDetail : "详情"
                cfg.secondaryTextProperties.color = .secondaryLabel
                cfg.secondaryTextProperties.numberOfLines = showErrorDetail ? 0 : 1
                cell.contentConfiguration = cfg
                return cell
            }
            switch indexPath.section - offset {
            case 0:
                var cfg = cell.defaultContentConfiguration()
                let isWt = session?.isWorktreeBound == true
                cfg.text = isWt ? "\(activeBranchName) · 工作树" : activeBranchName
                cfg.textProperties.font = .systemFont(ofSize: 15, weight: .semibold)
                var meta: [String] = []
                if let br = currentBranchInfo {
                    if br.ahead > 0 { meta.append("领先 \(br.ahead)") }
                    if br.behind > 0 { meta.append("落后 \(br.behind)") }
                }
                if let snap = gitSnapshot {
                    meta.append(snap.totalDirtyCount > 0 ? "\(snap.totalDirtyCount) 项变更" : "无未提交变更")
                }
                cfg.secondaryText = meta.isEmpty ? "无未提交变更" : meta.joined(separator: " · ")
                cfg.image = UIImage(systemName: "arrow.triangle.branch")
                cfg.imageProperties.tintColor = WovraTheme.accent
                cell.contentConfiguration = cfg
            case 1:
                var cfg = cell.defaultContentConfiguration()
                switch indexPath.row {
                case 0:
                    cfg.text = "暂存全部变更"
                    let toggle = UISwitch()
                    toggle.isOn = stageAllChanges
                    toggle.onTintColor = WovraTheme.accent
                    toggle.addTarget(self, action: #selector(stageAllChanged(_:)), for: .valueChanged)
                    cell.accessoryView = toggle
                case 1:
                    cfg.text = "提交"
                    cfg.textProperties.color = WovraTheme.accent
                    cfg.textProperties.font = .systemFont(ofSize: 14.5, weight: .semibold)
                    cfg.image = UIImage(systemName: "checkmark.circle")
                    cfg.imageProperties.tintColor = WovraTheme.accent
                case 2:
                    cfg.text = "推送"
                    cfg.textProperties.color = .label
                    cfg.image = UIImage(systemName: "arrow.up.circle")
                    cfg.imageProperties.tintColor = WovraTheme.accent
                default:
                    cfg.text = "拉取"
                    cfg.textProperties.color = .label
                    cfg.image = UIImage(systemName: "arrow.down.circle")
                    cfg.imageProperties.tintColor = WovraTheme.accent
                }
                cell.contentConfiguration = cfg
            default:
                var cfg = cell.defaultContentConfiguration()
                let files = (gitSnapshot?.changedFiles ?? []) + (gitSnapshot?.untrackedFiles ?? [])
                if files.isEmpty {
                    cfg.text = "无未提交变更"
                    cfg.textProperties.color = .secondaryLabel
                } else {
                    cfg.text = files[indexPath.row]
                    cfg.textProperties.font = .monospacedSystemFont(ofSize: 12.5, weight: .regular)
                }
                cell.contentConfiguration = cfg
            }

        case .worktrees:
            if indexPath.section == 0 {
                if indexPath.row == worktrees.count {
                    var cfg = cell.defaultContentConfiguration()
                    cfg.text = "新建工作树"
                    cfg.textProperties.color = WovraTheme.accent
                    cfg.textProperties.font = .systemFont(ofSize: 14.5, weight: .semibold)
                    cfg.image = UIImage(systemName: "plus.circle")
                    cfg.imageProperties.tintColor = WovraTheme.accent
                    cell.contentConfiguration = cfg
                } else {
                    let wt = worktrees[indexPath.row]
                    var cfg = cell.defaultContentConfiguration()
                    let tag = wt.isMain ? "主目录" : "工作树"
                    cfg.text = "\(wt.branch ?? "游离 HEAD") · \(tag)"
                    cfg.textProperties.font = .systemFont(ofSize: 14, weight: .semibold)
                    var sub = [WorkbenchLogic.shortenProjectPath(wt.path)]
                    if wt.dirtyCount > 0 { sub.append("\(wt.dirtyCount) 项变更") }
                    if !wt.linkedSessionIds.isEmpty { sub.append("\(wt.linkedSessionIds.count) 个对话") }
                    cfg.secondaryText = sub.joined(separator: " · ")
                    cfg.secondaryTextProperties.font = .systemFont(ofSize: 12)
                    cfg.secondaryTextProperties.color = .secondaryLabel
                    cell.contentConfiguration = cfg
                    cell.accessoryType = .disclosureIndicator
                }
            } else {
                let localBranches = (branchesResult?.branches ?? []).filter { !$0.isRemote }
                if indexPath.row == localBranches.count {
                    var cfg = cell.defaultContentConfiguration()
                    cfg.text = "新建分支"
                    cfg.textProperties.color = WovraTheme.accent
                    cfg.textProperties.font = .systemFont(ofSize: 14.5, weight: .semibold)
                    cfg.image = UIImage(systemName: "plus.circle")
                    cfg.imageProperties.tintColor = WovraTheme.accent
                    cell.contentConfiguration = cfg
                } else {
                    let br = localBranches[indexPath.row]
                    var cfg = cell.defaultContentConfiguration()
                    cfg.text = br.name
                    cfg.textProperties.font = .systemFont(ofSize: 14, weight: br.isCurrent ? .semibold : .regular)
                    cfg.textProperties.color = br.isCurrent ? WovraTheme.accent : .label
                    var meta: [String] = []
                    if br.ahead > 0 { meta.append("+\(br.ahead)") }
                    if br.behind > 0 { meta.append("-\(br.behind)") }
                    if br.worktreePath != nil { meta.append("工作树") }
                    cfg.secondaryText = meta.isEmpty ? nil : meta.joined(separator: " · ")
                    cell.contentConfiguration = cfg
                    cell.accessoryType = br.isCurrent ? .checkmark : .none
                    cell.tintColor = WovraTheme.accent
                }
            }

        case .github:
            switch indexPath.section {
            case 0:
                var cfg = cell.defaultContentConfiguration()
                if let gh = githubStatus, !gh.ghInstalled {
                    cfg.text = "未安装 GitHub CLI"
                    cfg.textProperties.color = .secondaryLabel
                } else if let gh = githubStatus, !gh.ghAuthenticated {
                    cfg.text = "未登录 GitHub 账号"
                    cfg.textProperties.color = .secondaryLabel
                } else if let pr = githubStatus?.currentPr {
                    if indexPath.row == 0 {
                        cfg.text = "#\(pr.number) \(pr.title)"
                        cfg.textProperties.font = .systemFont(ofSize: 14.5, weight: .semibold)
                        let checks = "检查 \(pr.checksSummary.passed)/\(pr.checksSummary.total)"
                        let draft = pr.isDraft ? "草稿 · " : ""
                        cfg.secondaryText = "\(draft)\(pr.headRef) → \(pr.baseRef) · \(checks)"
                        cell.accessoryType = .disclosureIndicator
                    } else {
                        cfg.text = "创建新 PR"
                        cfg.textProperties.color = WovraTheme.accent
                        cfg.image = UIImage(systemName: "plus.circle")
                        cfg.imageProperties.tintColor = WovraTheme.accent
                    }
                } else {
                    cfg.text = "创建 PR"
                    cfg.secondaryText = activeBranchName
                    cfg.textProperties.color = WovraTheme.accent
                    cfg.image = UIImage(systemName: "plus.circle")
                    cfg.imageProperties.tintColor = WovraTheme.accent
                }
                cell.contentConfiguration = cfg
            case 1:
                var cfg = cell.defaultContentConfiguration()
                if pullRequests.isEmpty {
                    cfg.text = "暂无 PR"
                    cfg.textProperties.color = .secondaryLabel
                } else {
                    let pr = pullRequests[indexPath.row]
                    cfg.text = "#\(pr.number) \(pr.title)"
                    cfg.textProperties.font = .systemFont(ofSize: 14, weight: .medium)
                    cfg.secondaryText = "\(pr.headRef) → \(pr.baseRef) · 检查 \(pr.checksSummary.passed)/\(pr.checksSummary.total)"
                    cell.accessoryType = .disclosureIndicator
                }
                cell.contentConfiguration = cfg
            default:
                var cfg = cell.defaultContentConfiguration()
                if issues.isEmpty {
                    cfg.text = "暂无议题"
                    cfg.textProperties.color = .secondaryLabel
                } else {
                    let issue = issues[indexPath.row]
                    cfg.text = "#\(issue.number) \(issue.title)"
                    cfg.textProperties.font = .systemFont(ofSize: 14, weight: .medium)
                    let labelStr = issue.labels.isEmpty ? nil : issue.labels.joined(separator: ", ")
                    cfg.secondaryText = [issue.author, labelStr].compactMap { $0 }.joined(separator: " · ")
                    cell.accessoryType = .disclosureIndicator
                }
                cell.contentConfiguration = cfg
            }
        }

        return cell
    }

    @objc private func stageAllChanged(_ sender: UISwitch) {
        stageAllChanges = sender.isOn
    }

    func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)
        guard isIdentityValid else {
            dismissForStaleIdentity()
            return
        }
        let cell = tableView.cellForRow(at: indexPath)
        switch activeSegment {
        case .commitSync:
            let offset = bannerError != nil ? 1 : 0
            if offset == 1 && indexPath.section == 0 {
                showErrorDetail.toggle()
                tableView.reloadRows(at: [indexPath], with: .automatic)
                return
            }
            if indexPath.section - offset == 1 {
                switch indexPath.row {
                case 1: promptCommit()
                case 2: confirmAndPush()
                case 3: performPull()
                default: break
                }
            }
        case .worktrees:
            if indexPath.section == 0 {
                if indexPath.row == worktrees.count {
                    promptCreateWorktree()
                } else {
                    presentWorktreeActions(worktrees[indexPath.row], sourceView: cell)
                }
            } else {
                let localBranches = (branchesResult?.branches ?? []).filter { !$0.isRemote }
                if indexPath.row == localBranches.count {
                    promptNewBranch()
                } else {
                    let br = localBranches[indexPath.row]
                    if !br.isCurrent {
                        checkoutBranch(br.name, create: false)
                    }
                }
            }
        case .github:
            switch indexPath.section {
            case 0:
                guard let gh = githubStatus, gh.ghInstalled && gh.ghAuthenticated else { return }
                if let pr = gh.currentPr, indexPath.row == 0 {
                    presentPrActions(pr, sourceView: cell)
                } else {
                    promptCreatePr()
                }
            case 1:
                guard !pullRequests.isEmpty else { return }
                presentPrActions(pullRequests[indexPath.row], sourceView: cell)
            case 2:
                guard !issues.isEmpty else { return }
                presentIssueActions(issues[indexPath.row], sourceView: cell)
            default:
                break
            }
        }
    }
}
