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
        let vc = TimelineViewController(launchMode: ReplicaLaunchMode.defaultForProcess)
        self.timelineViewController = vc
        let nav = UINavigationController(rootViewController: vc)
        nav.navigationBar.prefersLargeTitles = false
        window.rootViewController = nav
        window.makeKeyAndVisible()
        self.window = window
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
