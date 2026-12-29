import UIKit

final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?
    private weak var timelineViewController: TimelineViewController?
    private var backgroundQuiesceTaskId: UIBackgroundTaskIdentifier = .invalid

    func scene(
        _ scene: UIScene,
        willConnectTo session: UISceneSession,
        options connectionOptions: UIScene.ConnectionOptions
    ) {
        guard let windowScene = scene as? UIWindowScene else { return }
        let window = UIWindow(windowScene: windowScene)
        window.tintColor = WovraTheme.accent

        let vc = TimelineViewController(launchMode: ReplicaLaunchMode.defaultForProcess)
        self.timelineViewController = vc
        let nav = UINavigationController(rootViewController: vc)
        Self.configureNavigationBarAppearance(nav.navigationBar)
        window.rootViewController = nav
        window.makeKeyAndVisible()
        self.window = window
    }

    static func configureNavigationBarAppearance(_ navigationBar: UINavigationBar) {
        navigationBar.prefersLargeTitles = false
        navigationBar.tintColor = .label

        let appearance = UINavigationBarAppearance()
        appearance.configureWithOpaqueBackground()
        appearance.backgroundColor = WovraTheme.canvas
        appearance.shadowColor = WovraTheme.hairline
        appearance.titleTextAttributes = [
            .font: UIFont.systemFont(ofSize: 16, weight: .semibold),
            .foregroundColor: UIColor.label,
        ]

        let buttonAppearance = UIBarButtonItemAppearance(style: .plain)
        buttonAppearance.normal.titleTextAttributes = [
            .font: UIFont.systemFont(ofSize: 14, weight: .medium),
            .foregroundColor: UIColor.label,
        ]
        appearance.buttonAppearance = buttonAppearance

        navigationBar.standardAppearance = appearance
        navigationBar.scrollEdgeAppearance = appearance
        navigationBar.compactAppearance = appearance
    }

    func sceneWillEnterForeground(_ scene: UIScene) {
        endBackgroundQuiesceTask()
        MetricsTracker.shared.markSceneWillEnterForeground()
        timelineViewController?.handleSceneWillEnterForeground()
    }

    func sceneDidBecomeActive(_ scene: UIScene) {
        DispatchQueue.main.async { [weak self] in
            MetricsTracker.shared.markSceneDidBecomeInteractive()
            self?.timelineViewController?.handleSceneDidBecomeActive()
        }
    }

    func sceneDidEnterBackground(_ scene: UIScene) {
        endBackgroundQuiesceTask()
        backgroundQuiesceTaskId = UIApplication.shared.beginBackgroundTask(withName: "dev.wovra.quiesce") { [weak self] in
            self?.endBackgroundQuiesceTask()
        }
        guard let vc = timelineViewController else {
            endBackgroundQuiesceTask()
            return
        }
        vc.handleSceneDidEnterBackground { [weak self] in
            self?.endBackgroundQuiesceTask()
        }
    }

    private func endBackgroundQuiesceTask() {
        let taskId = backgroundQuiesceTaskId
        guard taskId != .invalid else { return }
        backgroundQuiesceTaskId = .invalid
        UIApplication.shared.endBackgroundTask(taskId)
    }
}
