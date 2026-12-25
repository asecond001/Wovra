import UIKit

final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?
    private weak var timelineViewController: TimelineViewController?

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
        MetricsTracker.shared.markSceneWillEnterForeground()
    }

    func sceneDidBecomeActive(_ scene: UIScene) {
        DispatchQueue.main.async { [weak self] in
            MetricsTracker.shared.markSceneDidBecomeInteractive()
            self?.timelineViewController?.handleSceneDidBecomeActive()
        }
    }

    func sceneDidEnterBackground(_ scene: UIScene) {
        timelineViewController?.handleSceneDidEnterBackground()
    }
}
