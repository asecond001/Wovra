#!/usr/bin/env python3
"""Generates ios/Wovra.xcodeproj for the Wovra iOS UIKit app and XCTest target."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IOS_DIR = ROOT / "ios"
PROJ_DIR = IOS_DIR / "Wovra.xcodeproj"
SCHEME_DIR = PROJ_DIR / "xcshareddata" / "xcschemes"

# Deterministic 24-hex-char Xcode object IDs
IDS = {
    "project": "AA0000000000000000000001",
    "main_group": "AA0000000000000000000002",
    "products_group": "AA0000000000000000000003",
    "app_group": "AA0000000000000000000004",
    "sources_group": "AA0000000000000000000005",
    "generated_group": "AA0000000000000000000006",
    "resources_group": "AA0000000000000000000007",
    "frameworks_group": "AA0000000000000000000008",
    "tests_group": "AA0000000000000000000009",

    "app_product": "AA0000000000000000000010",
    "test_product": "AA0000000000000000000011",
    "app_target": "AA0000000000000000000012",
    "test_target": "AA0000000000000000000013",
    "test_dep": "AA0000000000000000000014",
    "test_proxy": "AA0000000000000000000015",

    "proj_cfg_list": "AA0000000000000000000020",
    "proj_cfg_debug": "AA0000000000000000000021",
    "proj_cfg_release": "AA0000000000000000000022",
    "app_cfg_list": "AA0000000000000000000023",
    "app_cfg_debug": "AA0000000000000000000024",
    "app_cfg_release": "AA0000000000000000000025",
    "test_cfg_list": "AA0000000000000000000026",
    "test_cfg_debug": "AA0000000000000000000027",
    "test_cfg_release": "AA0000000000000000000028",

    "app_sources_phase": "AA0000000000000000000030",
    "app_frameworks_phase": "AA0000000000000000000031",
    "app_resources_phase": "AA0000000000000000000032",
    "test_sources_phase": "AA0000000000000000000033",
    "test_frameworks_phase": "AA0000000000000000000034",
    "test_resources_phase": "AA0000000000000000000035",

    "ref_app_delegate": "AA0000000000000000000101",
    "ref_scene_delegate": "AA0000000000000000000102",
    "ref_metrics": "AA0000000000000000000103",
    "ref_service": "AA0000000000000000000104",
    "ref_cells": "AA0000000000000000000105",
    "ref_panel": "AA0000000000000000000106",
    "ref_timeline": "AA0000000000000000000107",
    "ref_ffi_swift": "AA0000000000000000000108",
    "ref_info_plist": "AA0000000000000000000109",
    "ref_launch": "AA0000000000000000000110",
    "ref_assets": "AA0000000000000000000111",
    "ref_sample_db": "AA0000000000000000000112",
    "ref_xcfw": "AA0000000000000000000113",
    "ref_tests_swift": "AA0000000000000000000114",
    "ref_sync_models": "AA0000000000000000000115",
    "ref_keychain_identity": "AA0000000000000000000116",
    "ref_live_ffi_transport": "AA0000000000000000000117",
    "ref_sync_coordinator": "AA0000000000000000000118",
    "ref_revoked_lockout": "AA0000000000000000000119",
    "ref_pairing_vc": "AA000000000000000000011A",
    "ref_diff_viewer_vc": "AA000000000000000000011B",
    "ref_approval_sheet_vc": "AA000000000000000000011C",
    "ref_mock_sync_transport": "AA000000000000000000011D",
    "ref_m2_tests_swift": "AA000000000000000000011E",
    "ref_workbench_models": "AA0000000000000000000120",
    "ref_workbench_service": "AA0000000000000000000121",
    "ref_project_chooser_vc": "AA0000000000000000000122",
    "ref_git_github_vc": "AA0000000000000000000123",
    "ref_model_picker_vc": "AA0000000000000000000124",
    "ref_image_preview_vc": "AA0000000000000000000125",
    "ref_workbench_tests_swift": "AA0000000000000000000126",
    "ref_relay_ca": "AA0000000000000000000199",

    "bf_app_delegate": "AA0000000000000000000201",
    "bf_scene_delegate": "AA0000000000000000000202",
    "bf_metrics": "AA0000000000000000000203",
    "bf_service": "AA0000000000000000000204",
    "bf_cells": "AA0000000000000000000205",
    "bf_panel": "AA0000000000000000000206",
    "bf_timeline": "AA0000000000000000000207",
    "bf_ffi_swift": "AA0000000000000000000208",
    "bf_launch": "AA0000000000000000000210",
    "bf_assets": "AA0000000000000000000211",
    "bf_sample_db": "AA0000000000000000000212",
    "bf_xcfw": "AA0000000000000000000213",
    "bf_tests_swift": "AA0000000000000000000214",
    "bf_sync_models": "AA0000000000000000000215",
    "bf_keychain_identity": "AA0000000000000000000216",
    "bf_live_ffi_transport": "AA0000000000000000000217",
    "bf_sync_coordinator": "AA0000000000000000000218",
    "bf_revoked_lockout": "AA0000000000000000000219",
    "bf_pairing_vc": "AA000000000000000000021A",
    "bf_diff_viewer_vc": "AA000000000000000000021B",
    "bf_approval_sheet_vc": "AA000000000000000000021C",
    "bf_mock_sync_transport": "AA000000000000000000021D",
    "bf_m2_tests_swift": "AA000000000000000000021E",
    "bf_workbench_models": "AA0000000000000000000220",
    "bf_workbench_service": "AA0000000000000000000221",
    "bf_project_chooser_vc": "AA0000000000000000000222",
    "bf_git_github_vc": "AA0000000000000000000223",
    "bf_model_picker_vc": "AA0000000000000000000224",
    "bf_image_preview_vc": "AA0000000000000000000225",
    "bf_workbench_tests_swift": "AA0000000000000000000226",
    "bf_relay_ca": "AA0000000000000000000299",
}

PBXPROJ = f"""// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{
	}};
	objectVersion = 56;
	objects = {{

/* Begin PBXBuildFile section */
		{IDS['bf_app_delegate']} /* AppDelegate.swift in Sources */ = {{isa = PBXBuildFile; fileRef = {IDS['ref_app_delegate']} /* AppDelegate.swift */; }};
		{IDS['bf_scene_delegate']} /* SceneDelegate.swift in Sources */ = {{isa = PBXBuildFile; fileRef = {IDS['ref_scene_delegate']} /* SceneDelegate.swift */; }};
		{IDS['bf_metrics']} /* MetricsTracker.swift in Sources */ = {{isa = PBXBuildFile; fileRef = {IDS['ref_metrics']} /* MetricsTracker.swift */; }};
		{IDS['bf_service']} /* ReplicaService.swift in Sources */ = {{isa = PBXBuildFile; fileRef = {IDS['ref_service']} /* ReplicaService.swift */; }};
		{IDS['bf_cells']} /* TimelineCells.swift in Sources */ = {{isa = PBXBuildFile; fileRef = {IDS['ref_cells']} /* TimelineCells.swift */; }};
		{IDS['bf_panel']} /* MetricsPanelView.swift in Sources */ = {{isa = PBXBuildFile; fileRef = {IDS['ref_panel']} /* MetricsPanelView.swift */; }};
		{IDS['bf_timeline']} /* TimelineViewController.swift in Sources */ = {{isa = PBXBuildFile; fileRef = {IDS['ref_timeline']} /* TimelineViewController.swift */; }};
		{IDS['bf_ffi_swift']} /* wovra_ffi.swift in Sources */ = {{isa = PBXBuildFile; fileRef = {IDS['ref_ffi_swift']} /* wovra_ffi.swift */; }};
		{IDS['bf_launch']} /* LaunchScreen.storyboard in Resources */ = {{isa = PBXBuildFile; fileRef = {IDS['ref_launch']} /* LaunchScreen.storyboard */; }};
		{IDS['bf_assets']} /* Assets.xcassets in Resources */ = {{isa = PBXBuildFile; fileRef = {IDS['ref_assets']} /* Assets.xcassets */; }};
		{IDS['bf_relay_ca']} /* WovraRelayCA.pem in Resources */ = {{isa = PBXBuildFile; fileRef = {IDS['ref_relay_ca']} /* WovraRelayCA.pem */; }};
		{IDS['bf_sample_db']} /* wovra-sample-100k.db in Resources */ = {{isa = PBXBuildFile; fileRef = {IDS['ref_sample_db']} /* wovra-sample-100k.db */; }};
		{IDS['bf_xcfw']} /* WovraFFI.xcframework in Frameworks */ = {{isa = PBXBuildFile; fileRef = {IDS['ref_xcfw']} /* WovraFFI.xcframework */; }};
		{IDS['bf_tests_swift']} /* WovraTests.swift in Sources */ = {{isa = PBXBuildFile; fileRef = {IDS['ref_tests_swift']} /* WovraTests.swift */; }};
		{IDS['bf_sync_models']} /* SyncModels.swift in Sources */ = {{isa = PBXBuildFile; fileRef = {IDS['ref_sync_models']} /* SyncModels.swift */; }};
		{IDS['bf_keychain_identity']} /* KeychainIdentityStore.swift in Sources */ = {{isa = PBXBuildFile; fileRef = {IDS['ref_keychain_identity']} /* KeychainIdentityStore.swift */; }};
		{IDS['bf_live_ffi_transport']} /* LiveFfiSyncTransport.swift in Sources */ = {{isa = PBXBuildFile; fileRef = {IDS['ref_live_ffi_transport']} /* LiveFfiSyncTransport.swift */; }};
		{IDS['bf_sync_coordinator']} /* SyncCoordinator.swift in Sources */ = {{isa = PBXBuildFile; fileRef = {IDS['ref_sync_coordinator']} /* SyncCoordinator.swift */; }};
		{IDS['bf_revoked_lockout']} /* RevokedLockoutView.swift in Sources */ = {{isa = PBXBuildFile; fileRef = {IDS['ref_revoked_lockout']} /* RevokedLockoutView.swift */; }};
		{IDS['bf_pairing_vc']} /* PairingViewController.swift in Sources */ = {{isa = PBXBuildFile; fileRef = {IDS['ref_pairing_vc']} /* PairingViewController.swift */; }};
		{IDS['bf_diff_viewer_vc']} /* DiffViewerViewController.swift in Sources */ = {{isa = PBXBuildFile; fileRef = {IDS['ref_diff_viewer_vc']} /* DiffViewerViewController.swift */; }};
		{IDS['bf_approval_sheet_vc']} /* ApprovalSheetViewController.swift in Sources */ = {{isa = PBXBuildFile; fileRef = {IDS['ref_approval_sheet_vc']} /* ApprovalSheetViewController.swift */; }};
		{IDS['bf_mock_sync_transport']} /* MockSyncTransport.swift in Sources */ = {{isa = PBXBuildFile; fileRef = {IDS['ref_mock_sync_transport']} /* MockSyncTransport.swift */; }};
		{IDS['bf_m2_tests_swift']} /* WovraM2Tests.swift in Sources */ = {{isa = PBXBuildFile; fileRef = {IDS['ref_m2_tests_swift']} /* WovraM2Tests.swift */; }};
		{IDS['bf_workbench_models']} /* WorkbenchModels.swift in Sources */ = {{isa = PBXBuildFile; fileRef = {IDS['ref_workbench_models']} /* WorkbenchModels.swift */; }};
		{IDS['bf_workbench_service']} /* WorkbenchService.swift in Sources */ = {{isa = PBXBuildFile; fileRef = {IDS['ref_workbench_service']} /* WorkbenchService.swift */; }};
		{IDS['bf_project_chooser_vc']} /* ProjectChooserViewController.swift in Sources */ = {{isa = PBXBuildFile; fileRef = {IDS['ref_project_chooser_vc']} /* ProjectChooserViewController.swift */; }};
		{IDS['bf_git_github_vc']} /* GitGithubViewController.swift in Sources */ = {{isa = PBXBuildFile; fileRef = {IDS['ref_git_github_vc']} /* GitGithubViewController.swift */; }};
		{IDS['bf_model_picker_vc']} /* ModelPickerViewController.swift in Sources */ = {{isa = PBXBuildFile; fileRef = {IDS['ref_model_picker_vc']} /* ModelPickerViewController.swift */; }};
		{IDS['bf_image_preview_vc']} /* ImagePreviewViewController.swift in Sources */ = {{isa = PBXBuildFile; fileRef = {IDS['ref_image_preview_vc']} /* ImagePreviewViewController.swift */; }};
		{IDS['bf_workbench_tests_swift']} /* WovraWorkbenchParityTests.swift in Sources */ = {{isa = PBXBuildFile; fileRef = {IDS['ref_workbench_tests_swift']} /* WovraWorkbenchParityTests.swift */; }};
/* End PBXBuildFile section */

/* Begin PBXContainerItemProxy section */
		{IDS['test_proxy']} /* PBXContainerItemProxy */ = {{
			isa = PBXContainerItemProxy;
			containerPortal = {IDS['project']} /* Project object */;
			proxyType = 1;
			remoteGlobalIDString = {IDS['app_target']};
			remoteInfo = Wovra;
		}};
/* End PBXContainerItemProxy section */

/* Begin PBXFileReference section */
		{IDS['app_product']} /* Wovra.app */ = {{isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = Wovra.app; sourceTree = BUILT_PRODUCTS_DIR; }};
		{IDS['test_product']} /* WovraTests.xctest */ = {{isa = PBXFileReference; explicitFileType = wrapper.cfbundle; includeInIndex = 0; path = WovraTests.xctest; sourceTree = BUILT_PRODUCTS_DIR; }};
		{IDS['ref_app_delegate']} /* AppDelegate.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = AppDelegate.swift; sourceTree = "<group>"; }};
		{IDS['ref_scene_delegate']} /* SceneDelegate.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = SceneDelegate.swift; sourceTree = "<group>"; }};
		{IDS['ref_metrics']} /* MetricsTracker.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = MetricsTracker.swift; sourceTree = "<group>"; }};
		{IDS['ref_service']} /* ReplicaService.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = ReplicaService.swift; sourceTree = "<group>"; }};
		{IDS['ref_cells']} /* TimelineCells.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = TimelineCells.swift; sourceTree = "<group>"; }};
		{IDS['ref_panel']} /* MetricsPanelView.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = MetricsPanelView.swift; sourceTree = "<group>"; }};
		{IDS['ref_timeline']} /* TimelineViewController.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = TimelineViewController.swift; sourceTree = "<group>"; }};
		{IDS['ref_ffi_swift']} /* wovra_ffi.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = wovra_ffi.swift; sourceTree = "<group>"; }};
		{IDS['ref_info_plist']} /* Info.plist */ = {{isa = PBXFileReference; lastKnownFileType = text.plist.xml; path = Info.plist; sourceTree = "<group>"; }};
		{IDS['ref_launch']} /* LaunchScreen.storyboard */ = {{isa = PBXFileReference; lastKnownFileType = file.storyboard; path = LaunchScreen.storyboard; sourceTree = "<group>"; }};
		{IDS['ref_assets']} /* Assets.xcassets */ = {{isa = PBXFileReference; lastKnownFileType = folder.assetcatalog; path = Assets.xcassets; sourceTree = "<group>"; }};
		{IDS['ref_relay_ca']} /* WovraRelayCA.pem */ = {{isa = PBXFileReference; lastKnownFileType = text; path = WovraRelayCA.pem; sourceTree = "<group>"; }};
		{IDS['ref_sample_db']} /* wovra-sample-100k.db */ = {{isa = PBXFileReference; lastKnownFileType = file; path = "wovra-sample-100k.db"; sourceTree = "<group>"; }};
		{IDS['ref_xcfw']} /* WovraFFI.xcframework */ = {{isa = PBXFileReference; lastKnownFileType = wrapper.xcframework; path = WovraFFI.xcframework; sourceTree = "<group>"; }};
		{IDS['ref_tests_swift']} /* WovraTests.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = WovraTests.swift; sourceTree = "<group>"; }};
		{IDS['ref_sync_models']} /* SyncModels.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = SyncModels.swift; sourceTree = "<group>"; }};
		{IDS['ref_keychain_identity']} /* KeychainIdentityStore.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = KeychainIdentityStore.swift; sourceTree = "<group>"; }};
		{IDS['ref_live_ffi_transport']} /* LiveFfiSyncTransport.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = LiveFfiSyncTransport.swift; sourceTree = "<group>"; }};
		{IDS['ref_sync_coordinator']} /* SyncCoordinator.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = SyncCoordinator.swift; sourceTree = "<group>"; }};
		{IDS['ref_revoked_lockout']} /* RevokedLockoutView.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = RevokedLockoutView.swift; sourceTree = "<group>"; }};
		{IDS['ref_pairing_vc']} /* PairingViewController.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = PairingViewController.swift; sourceTree = "<group>"; }};
		{IDS['ref_diff_viewer_vc']} /* DiffViewerViewController.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = DiffViewerViewController.swift; sourceTree = "<group>"; }};
		{IDS['ref_approval_sheet_vc']} /* ApprovalSheetViewController.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = ApprovalSheetViewController.swift; sourceTree = "<group>"; }};
		{IDS['ref_mock_sync_transport']} /* MockSyncTransport.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = MockSyncTransport.swift; sourceTree = "<group>"; }};
		{IDS['ref_m2_tests_swift']} /* WovraM2Tests.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = WovraM2Tests.swift; sourceTree = "<group>"; }};
		{IDS['ref_workbench_models']} /* WorkbenchModels.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = WorkbenchModels.swift; sourceTree = "<group>"; }};
		{IDS['ref_workbench_service']} /* WorkbenchService.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = WorkbenchService.swift; sourceTree = "<group>"; }};
		{IDS['ref_project_chooser_vc']} /* ProjectChooserViewController.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = ProjectChooserViewController.swift; sourceTree = "<group>"; }};
		{IDS['ref_git_github_vc']} /* GitGithubViewController.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = GitGithubViewController.swift; sourceTree = "<group>"; }};
		{IDS['ref_model_picker_vc']} /* ModelPickerViewController.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = ModelPickerViewController.swift; sourceTree = "<group>"; }};
		{IDS['ref_image_preview_vc']} /* ImagePreviewViewController.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = ImagePreviewViewController.swift; sourceTree = "<group>"; }};
		{IDS['ref_workbench_tests_swift']} /* WovraWorkbenchParityTests.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = WovraWorkbenchParityTests.swift; sourceTree = "<group>"; }};
/* End PBXFileReference section */

/* Begin PBXFrameworksBuildPhase section */
		{IDS['app_frameworks_phase']} /* Frameworks */ = {{
			isa = PBXFrameworksBuildPhase;
			buildActionMask = 2147483647;
			files = (
				{IDS['bf_xcfw']} /* WovraFFI.xcframework in Frameworks */,
			);
			runOnlyForDeploymentPostprocessing = 0;
		}};
		{IDS['test_frameworks_phase']} /* Frameworks */ = {{
			isa = PBXFrameworksBuildPhase;
			buildActionMask = 2147483647;
			files = (
			);
			runOnlyForDeploymentPostprocessing = 0;
		}};
/* End PBXFrameworksBuildPhase section */

/* Begin PBXGroup section */
		{IDS['main_group']} = {{
			isa = PBXGroup;
			children = (
				{IDS['app_group']} /* WovraApp */,
				{IDS['frameworks_group']} /* Frameworks */,
				{IDS['tests_group']} /* WovraTests */,
				{IDS['products_group']} /* Products */,
			);
			sourceTree = "<group>";
		}};
		{IDS['products_group']} /* Products */ = {{
			isa = PBXGroup;
			children = (
				{IDS['app_product']} /* Wovra.app */,
				{IDS['test_product']} /* WovraTests.xctest */,
			);
			name = Products;
			sourceTree = "<group>";
		}};
		{IDS['app_group']} /* WovraApp */ = {{
			isa = PBXGroup;
			children = (
				{IDS['sources_group']} /* Sources */,
				{IDS['generated_group']} /* Generated */,
				{IDS['resources_group']} /* Resources */,
			);
			path = WovraApp;
			sourceTree = "<group>";
		}};
		{IDS['sources_group']} /* Sources */ = {{
			isa = PBXGroup;
			children = (
				{IDS['ref_app_delegate']} /* AppDelegate.swift */,
				{IDS['ref_scene_delegate']} /* SceneDelegate.swift */,
				{IDS['ref_metrics']} /* MetricsTracker.swift */,
				{IDS['ref_service']} /* ReplicaService.swift */,
				{IDS['ref_cells']} /* TimelineCells.swift */,
				{IDS['ref_panel']} /* MetricsPanelView.swift */,
				{IDS['ref_timeline']} /* TimelineViewController.swift */,
				{IDS['ref_sync_models']} /* SyncModels.swift */,
				{IDS['ref_keychain_identity']} /* KeychainIdentityStore.swift */,
				{IDS['ref_live_ffi_transport']} /* LiveFfiSyncTransport.swift */,
				{IDS['ref_sync_coordinator']} /* SyncCoordinator.swift */,
				{IDS['ref_revoked_lockout']} /* RevokedLockoutView.swift */,
				{IDS['ref_pairing_vc']} /* PairingViewController.swift */,
				{IDS['ref_diff_viewer_vc']} /* DiffViewerViewController.swift */,
				{IDS['ref_approval_sheet_vc']} /* ApprovalSheetViewController.swift */,
				{IDS['ref_workbench_models']} /* WorkbenchModels.swift */,
				{IDS['ref_workbench_service']} /* WorkbenchService.swift */,
				{IDS['ref_project_chooser_vc']} /* ProjectChooserViewController.swift */,
				{IDS['ref_git_github_vc']} /* GitGithubViewController.swift */,
				{IDS['ref_model_picker_vc']} /* ModelPickerViewController.swift */,
				{IDS['ref_image_preview_vc']} /* ImagePreviewViewController.swift */,
			);
			path = Sources;
			sourceTree = "<group>";
		}};
		{IDS['generated_group']} /* Generated */ = {{
			isa = PBXGroup;
			children = (
				{IDS['ref_ffi_swift']} /* wovra_ffi.swift */,
			);
			path = Generated;
			sourceTree = "<group>";
		}};
		{IDS['resources_group']} /* Resources */ = {{
			isa = PBXGroup;
			children = (
				{IDS['ref_info_plist']} /* Info.plist */,
				{IDS['ref_launch']} /* LaunchScreen.storyboard */,
				{IDS['ref_assets']} /* Assets.xcassets */,
				{IDS['ref_relay_ca']} /* WovraRelayCA.pem */,
				{IDS['ref_sample_db']} /* wovra-sample-100k.db */,
			);
			path = Resources;
			sourceTree = "<group>";
		}};
		{IDS['frameworks_group']} /* Frameworks */ = {{
			isa = PBXGroup;
			children = (
				{IDS['ref_xcfw']} /* WovraFFI.xcframework */,
			);
			path = Frameworks;
			sourceTree = "<group>";
		}};
		{IDS['tests_group']} /* WovraTests */ = {{
			isa = PBXGroup;
			children = (
				{IDS['ref_tests_swift']} /* WovraTests.swift */,
				{IDS['ref_mock_sync_transport']} /* MockSyncTransport.swift */,
				{IDS['ref_m2_tests_swift']} /* WovraM2Tests.swift */,
				{IDS['ref_workbench_tests_swift']} /* WovraWorkbenchParityTests.swift */,
			);
			path = WovraTests;
			sourceTree = "<group>";
		}};
/* End PBXGroup section */

/* Begin PBXNativeTarget section */
		{IDS['app_target']} /* Wovra */ = {{
			isa = PBXNativeTarget;
			buildConfigurationList = {IDS['app_cfg_list']} /* Build configuration list for PBXNativeTarget "Wovra" */;
			buildPhases = (
				{IDS['app_sources_phase']} /* Sources */,
				{IDS['app_frameworks_phase']} /* Frameworks */,
				{IDS['app_resources_phase']} /* Resources */,
			);
			buildRules = (
			);
			dependencies = (
			);
			name = Wovra;
			productName = Wovra;
			productReference = {IDS['app_product']} /* Wovra.app */;
			productType = "com.apple.product-type.application";
		}};
		{IDS['test_target']} /* WovraTests */ = {{
			isa = PBXNativeTarget;
			buildConfigurationList = {IDS['test_cfg_list']} /* Build configuration list for PBXNativeTarget "WovraTests" */;
			buildPhases = (
				{IDS['test_sources_phase']} /* Sources */,
				{IDS['test_frameworks_phase']} /* Frameworks */,
				{IDS['test_resources_phase']} /* Resources */,
			);
			buildRules = (
			);
			dependencies = (
				{IDS['test_dep']} /* PBXTargetDependency */,
			);
			name = WovraTests;
			productName = WovraTests;
			productReference = {IDS['test_product']} /* WovraTests.xctest */;
			productType = "com.apple.product-type.bundle.unit-test";
		}};
/* End PBXNativeTarget section */

/* Begin PBXProject section */
		{IDS['project']} /* Project object */ = {{
			isa = PBXProject;
			attributes = {{
				BuildIndependentTargetsInParallel = 1;
				LastSwiftUpdateCheck = 1600;
				LastUpgradeCheck = 1600;
				TargetAttributes = {{
					{IDS['app_target']} = {{
						CreatedOnToolsVersion = 16.0;
					}};
					{IDS['test_target']} = {{
						CreatedOnToolsVersion = 16.0;
						TestTargetID = {IDS['app_target']};
					}};
				}};
			}};
			buildConfigurationList = {IDS['proj_cfg_list']} /* Build configuration list for PBXProject "Wovra" */;
			compatibilityVersion = "Xcode 14.0";
			developmentRegion = en;
			hasScannedForEncodings = 0;
			knownRegions = (
				en,
				Base,
			);
			mainGroup = {IDS['main_group']};
			productRefGroup = {IDS['products_group']} /* Products */;
			projectDirPath = "";
			projectRoot = "";
			targets = (
				{IDS['app_target']} /* Wovra */,
				{IDS['test_target']} /* WovraTests */,
			);
		}};
/* End PBXProject section */

/* Begin PBXResourcesBuildPhase section */
		{IDS['app_resources_phase']} /* Resources */ = {{
			isa = PBXResourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
				{IDS['bf_launch']} /* LaunchScreen.storyboard in Resources */,
				{IDS['bf_assets']} /* Assets.xcassets in Resources */,
				{IDS['bf_relay_ca']} /* WovraRelayCA.pem in Resources */,
				{IDS['bf_sample_db']} /* wovra-sample-100k.db in Resources */,
			);
			runOnlyForDeploymentPostprocessing = 0;
		}};
		{IDS['test_resources_phase']} /* Resources */ = {{
			isa = PBXResourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
			);
			runOnlyForDeploymentPostprocessing = 0;
		}};
/* End PBXResourcesBuildPhase section */

/* Begin PBXSourcesBuildPhase section */
		{IDS['app_sources_phase']} /* Sources */ = {{
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
				{IDS['bf_app_delegate']} /* AppDelegate.swift in Sources */,
				{IDS['bf_scene_delegate']} /* SceneDelegate.swift in Sources */,
				{IDS['bf_metrics']} /* MetricsTracker.swift in Sources */,
				{IDS['bf_service']} /* ReplicaService.swift in Sources */,
				{IDS['bf_cells']} /* TimelineCells.swift in Sources */,
				{IDS['bf_panel']} /* MetricsPanelView.swift in Sources */,
				{IDS['bf_timeline']} /* TimelineViewController.swift in Sources */,
				{IDS['bf_ffi_swift']} /* wovra_ffi.swift in Sources */,
				{IDS['bf_sync_models']} /* SyncModels.swift in Sources */,
				{IDS['bf_keychain_identity']} /* KeychainIdentityStore.swift in Sources */,
				{IDS['bf_live_ffi_transport']} /* LiveFfiSyncTransport.swift in Sources */,
				{IDS['bf_sync_coordinator']} /* SyncCoordinator.swift in Sources */,
				{IDS['bf_revoked_lockout']} /* RevokedLockoutView.swift in Sources */,
				{IDS['bf_pairing_vc']} /* PairingViewController.swift in Sources */,
				{IDS['bf_diff_viewer_vc']} /* DiffViewerViewController.swift in Sources */,
				{IDS['bf_approval_sheet_vc']} /* ApprovalSheetViewController.swift in Sources */,
				{IDS['bf_workbench_models']} /* WorkbenchModels.swift in Sources */,
				{IDS['bf_workbench_service']} /* WorkbenchService.swift in Sources */,
				{IDS['bf_project_chooser_vc']} /* ProjectChooserViewController.swift in Sources */,
				{IDS['bf_git_github_vc']} /* GitGithubViewController.swift in Sources */,
				{IDS['bf_model_picker_vc']} /* ModelPickerViewController.swift in Sources */,
				{IDS['bf_image_preview_vc']} /* ImagePreviewViewController.swift in Sources */,
			);
			runOnlyForDeploymentPostprocessing = 0;
		}};
		{IDS['test_sources_phase']} /* Sources */ = {{
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
				{IDS['bf_tests_swift']} /* WovraTests.swift in Sources */,
				{IDS['bf_mock_sync_transport']} /* MockSyncTransport.swift in Sources */,
				{IDS['bf_m2_tests_swift']} /* WovraM2Tests.swift in Sources */,
				{IDS['bf_workbench_tests_swift']} /* WovraWorkbenchParityTests.swift in Sources */,
			);
			runOnlyForDeploymentPostprocessing = 0;
		}};
/* End PBXSourcesBuildPhase section */

/* Begin PBXTargetDependency section */
		{IDS['test_dep']} /* PBXTargetDependency */ = {{
			isa = PBXTargetDependency;
			target = {IDS['app_target']} /* Wovra */;
			targetProxy = {IDS['test_proxy']} /* PBXContainerItemProxy */;
		}};
/* End PBXTargetDependency section */

/* Begin XCBuildConfiguration section */
		{IDS['proj_cfg_debug']} /* Debug */ = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				ALWAYS_SEARCH_USER_PATHS = NO;
				CLANG_ENABLE_MODULES = YES;
				CLANG_ENABLE_OBJC_ARC = YES;
				COPY_PHASE_STRIP = NO;
				DEBUG_INFORMATION_FORMAT = dwarf;
				ENABLE_STRICT_OBJC_MSGSEND = YES;
				ENABLE_TESTABILITY = YES;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				MTL_ENABLE_DEBUG_INFO = INCLUDE_SOURCE;
				ONLY_ACTIVE_ARCH = YES;
				SDKROOT = iphoneos;
				SWIFT_ACTIVE_COMPILATION_CONDITIONS = "DEBUG $(inherited)";
				SWIFT_OPTIMIZATION_LEVEL = "-Onone";
				SWIFT_VERSION = 5.0;
			}};
			name = Debug;
		}};
		{IDS['proj_cfg_release']} /* Release */ = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				ALWAYS_SEARCH_USER_PATHS = NO;
				CLANG_ENABLE_MODULES = YES;
				CLANG_ENABLE_OBJC_ARC = YES;
				COPY_PHASE_STRIP = NO;
				DEBUG_INFORMATION_FORMAT = "dwarf-with-dsym";
				ENABLE_NS_ASSERTIONS = NO;
				ENABLE_STRICT_OBJC_MSGSEND = YES;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				SDKROOT = iphoneos;
				SWIFT_COMPILATION_MODE = wholemodule;
				SWIFT_OPTIMIZATION_LEVEL = "-O";
				SWIFT_VERSION = 5.0;
				VALIDATE_PRODUCT = YES;
			}};
			name = Release;
		}};
		{IDS['app_cfg_debug']} /* Debug */ = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				ASSETCATALOG_COMPILER_APPICON_NAME = AppIcon;
				CODE_SIGN_STYLE = Automatic;
				CURRENT_PROJECT_VERSION = 1;
				DEVELOPMENT_TEAM = PLDKGC2B26;
				ENABLE_USER_SCRIPT_SANDBOXING = YES;
				GENERATE_INFOPLIST_FILE = NO;
				INFOPLIST_FILE = WovraApp/Resources/Info.plist;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				LD_RUNPATH_SEARCH_PATHS = (
					"$(inherited)",
					"@executable_path/Frameworks",
				);
				MARKETING_VERSION = 0.3.1;
				PRODUCT_BUNDLE_IDENTIFIER = com.asecond.wovra;
				PRODUCT_NAME = "$(TARGET_NAME)";
				SUPPORTED_PLATFORMS = "iphoneos iphonesimulator";
				SUPPORTS_MACCATALYST = NO;
				TARGETED_DEVICE_FAMILY = 1;
			}};
			name = Debug;
		}};
		{IDS['app_cfg_release']} /* Release */ = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				ASSETCATALOG_COMPILER_APPICON_NAME = AppIcon;
				CODE_SIGN_STYLE = Automatic;
				CURRENT_PROJECT_VERSION = 1;
				DEVELOPMENT_TEAM = PLDKGC2B26;
				ENABLE_USER_SCRIPT_SANDBOXING = YES;
				GENERATE_INFOPLIST_FILE = NO;
				INFOPLIST_FILE = WovraApp/Resources/Info.plist;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				LD_RUNPATH_SEARCH_PATHS = (
					"$(inherited)",
					"@executable_path/Frameworks",
				);
				MARKETING_VERSION = 0.3.1;
				PRODUCT_BUNDLE_IDENTIFIER = com.asecond.wovra;
				PRODUCT_NAME = "$(TARGET_NAME)";
				SUPPORTED_PLATFORMS = "iphoneos iphonesimulator";
				SUPPORTS_MACCATALYST = NO;
				TARGETED_DEVICE_FAMILY = 1;
			}};
			name = Release;
		}};
		{IDS['test_cfg_debug']} /* Debug */ = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				BUNDLE_LOADER = "$(TEST_HOST)";
				CODE_SIGN_STYLE = Automatic;
				CURRENT_PROJECT_VERSION = 1;
				DEVELOPMENT_TEAM = PLDKGC2B26;
				GENERATE_INFOPLIST_FILE = YES;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				MARKETING_VERSION = 0.3.1;
				PRODUCT_BUNDLE_IDENTIFIER = com.asecond.wovra.tests;
				PRODUCT_NAME = "$(TARGET_NAME)";
				SUPPORTED_PLATFORMS = "iphoneos iphonesimulator";
				TARGETED_DEVICE_FAMILY = 1;
				TEST_HOST = "$(BUILT_PRODUCTS_DIR)/Wovra.app/$(BUNDLE_EXECUTABLE_FOLDER_PATH)/Wovra";
			}};
			name = Debug;
		}};
		{IDS['test_cfg_release']} /* Release */ = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				BUNDLE_LOADER = "$(TEST_HOST)";
				CODE_SIGN_STYLE = Automatic;
				CURRENT_PROJECT_VERSION = 1;
				DEVELOPMENT_TEAM = PLDKGC2B26;
				GENERATE_INFOPLIST_FILE = YES;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				MARKETING_VERSION = 0.3.1;
				PRODUCT_BUNDLE_IDENTIFIER = com.asecond.wovra.tests;
				PRODUCT_NAME = "$(TARGET_NAME)";
				SUPPORTED_PLATFORMS = "iphoneos iphonesimulator";
				TARGETED_DEVICE_FAMILY = 1;
				TEST_HOST = "$(BUILT_PRODUCTS_DIR)/Wovra.app/$(BUNDLE_EXECUTABLE_FOLDER_PATH)/Wovra";
			}};
			name = Release;
		}};
/* End XCBuildConfiguration section */

/* Begin XCConfigurationList section */
		{IDS['proj_cfg_list']} /* Build configuration list for PBXProject "Wovra" */ = {{
			isa = XCConfigurationList;
			buildConfigurations = (
				{IDS['proj_cfg_debug']} /* Debug */,
				{IDS['proj_cfg_release']} /* Release */,
			);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Release;
		}};
		{IDS['app_cfg_list']} /* Build configuration list for PBXNativeTarget "Wovra" */ = {{
			isa = XCConfigurationList;
			buildConfigurations = (
				{IDS['app_cfg_debug']} /* Debug */,
				{IDS['app_cfg_release']} /* Release */,
			);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Release;
		}};
		{IDS['test_cfg_list']} /* Build configuration list for PBXNativeTarget "WovraTests" */ = {{
			isa = XCConfigurationList;
			buildConfigurations = (
				{IDS['test_cfg_debug']} /* Debug */,
				{IDS['test_cfg_release']} /* Release */,
			);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Release;
		}};
/* End XCConfigurationList section */
	}};
	rootObject = {IDS['project']} /* Project object */;
}}
"""

SCHEME = f"""<?xml version="1.0" encoding="UTF-8"?>
<Scheme
   LastUpgradeVersion = "1600"
   version = "1.7">
   <BuildAction
      parallelizeBuildables = "YES"
      buildImplicitDependencies = "YES">
      <BuildActionEntries>
         <BuildActionEntry
            buildForTesting = "YES"
            buildForRunning = "YES"
            buildForProfiling = "YES"
            buildForArchiving = "YES"
            buildForAnalyzing = "YES">
            <BuildableReference
               BuildableIdentifier = "primary"
               BlueprintIdentifier = "{IDS['app_target']}"
               BuildableName = "Wovra.app"
               BlueprintName = "Wovra"
               ReferencedContainer = "container:Wovra.xcodeproj">
            </BuildableReference>
         </BuildActionEntry>
      </BuildActionEntries>
   </BuildAction>
   <TestAction
      buildConfiguration = "Debug"
      selectedDebuggerIdentifier = "Xcode.DebuggerFoundation.Debugger.LLDB"
      selectedLauncherIdentifier = "Xcode.DebuggerFoundation.Launcher.LLDB"
      shouldUseLaunchSchemeArgsEnv = "YES">
      <Testables>
         <TestableReference
            skipped = "NO">
            <BuildableReference
               BuildableIdentifier = "primary"
               BlueprintIdentifier = "{IDS['test_target']}"
               BuildableName = "WovraTests.xctest"
               BlueprintName = "WovraTests"
               ReferencedContainer = "container:Wovra.xcodeproj">
            </BuildableReference>
         </TestableReference>
      </Testables>
   </TestAction>
   <LaunchAction
      buildConfiguration = "Debug"
      selectedDebuggerIdentifier = "Xcode.DebuggerFoundation.Debugger.LLDB"
      selectedLauncherIdentifier = "Xcode.DebuggerFoundation.Launcher.LLDB"
      launchStyle = "0"
      useCustomWorkingDirectory = "NO"
      ignoresPersistentStateOnLaunch = "NO"
      debugDocumentVersioning = "YES"
      debugServiceExtension = "internal"
      allowLocationSimulation = "YES">
      <BuildableProductRunnable
         runnableDebuggingMode = "0">
         <BuildableReference
            BuildableIdentifier = "primary"
            BlueprintIdentifier = "{IDS['app_target']}"
            BuildableName = "Wovra.app"
            BlueprintName = "Wovra"
            ReferencedContainer = "container:Wovra.xcodeproj">
         </BuildableReference>
      </BuildableProductRunnable>
   </LaunchAction>
   <ProfileAction
      buildConfiguration = "Release"
      shouldUseLaunchSchemeArgsEnv = "YES"
      savedToolIdentifier = ""
      useCustomWorkingDirectory = "NO"
      debugDocumentVersioning = "YES">
      <BuildableProductRunnable
         runnableDebuggingMode = "0">
         <BuildableReference
            BuildableIdentifier = "primary"
            BlueprintIdentifier = "{IDS['app_target']}"
            BuildableName = "Wovra.app"
            BlueprintName = "Wovra"
            ReferencedContainer = "container:Wovra.xcodeproj">
         </BuildableReference>
      </BuildableProductRunnable>
   </ProfileAction>
   <AnalyzeAction
      buildConfiguration = "Debug">
   </AnalyzeAction>
   <ArchiveAction
      buildConfiguration = "Release"
      revealArchiveInOrganizer = "YES">
   </ArchiveAction>
</Scheme>
"""


def main():
    SCHEME_DIR.mkdir(parents=True, exist_ok=True)
    (PROJ_DIR / "project.pbxproj").write_text(PBXPROJ, encoding="utf-8")
    (SCHEME_DIR / "Wovra.xcscheme").write_text(SCHEME, encoding="utf-8")
    print(f"Generated {PROJ_DIR}")


if __name__ == "__main__":
    main()
