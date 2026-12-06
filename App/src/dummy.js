'use strict';
// Creates a throwaway iOS app and lets Xcode do the Apple-side work for it:
// register an App ID, create a development certificate and download a profile.
// Authentication is Xcode's own signed-in Apple ID. This module never sees a password.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const profiles = require('./profiles');
const identities = require('./identities');
const { runOk, cancelled } = require('./exec');
const { AppError } = require('./errors');

const STEPS = ['Prepare placeholder app', 'Ask Xcode to create signing assets', 'Find the new profile', 'Select the certificate'];
const TEAM_RE = /^[A-Z0-9]{10}$/;
const BUNDLE_RE = /^[A-Za-z0-9]([A-Za-z0-9-]*\.)+[A-Za-z0-9-]*[A-Za-z0-9]$/;

// The prefix predates the rename to IPA Swissknife and is kept on purpose: existing
// profiles, the installed placeholder and Apps/colok-roxy's injection filter use it.
function suggestBundleId(teamId) {
  return `com.ipasigner.d${String(teamId).toLowerCase()}`;
}

function validate({ teamId, bundleId }) {
  if (!TEAM_RE.test(teamId || '')) {
    throw new AppError('TEAM_INVALID', 'Choose a team', 'Pick the team to create the profile under. Teams appear here after you sign in to Xcode.');
  }
  if (!BUNDLE_RE.test(bundleId || '') || bundleId.length > 100) {
    throw new AppError('BUNDLE_ID_INVALID', 'Bundle ID is not valid', 'Use letters, digits, dots and hyphens, with at least one dot, for example com.example.placeholder.', bundleId);
  }
}

const SOURCE = `#import <UIKit/UIKit.h>

@interface AppDelegate : UIResponder <UIApplicationDelegate>
@property (strong, nonatomic) UIWindow *window;
@end

@implementation AppDelegate
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
  self.window = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
  self.window.rootViewController = [[UIViewController alloc] init];
  [self.window makeKeyAndVisible];
  return YES;
}
@end

int main(int argc, char *argv[]) {
  @autoreleasepool {
    return UIApplicationMain(argc, argv, nil, NSStringFromClass([AppDelegate class]));
  }
}
`;

const id = (n) => `A${String(n).padStart(23, '0')}`;

// A hand-written project keeps this independent of any template or generator.
function projectFile({ teamId, bundleId }) {
  const q = (s) => `"${s}"`;
  const targetSettings = (name) => `
		${id(name)} /* ${name === 21 ? 'Debug' : 'Release'} */ = {
			isa = XCBuildConfiguration;
			buildSettings = {
				CLANG_ENABLE_MODULES = YES;
				CLANG_ENABLE_OBJC_ARC = YES;
				CODE_SIGN_STYLE = Automatic;
				CURRENT_PROJECT_VERSION = 1;
				DEVELOPMENT_TEAM = ${teamId};
				GENERATE_INFOPLIST_FILE = YES;
				INFOPLIST_KEY_UILaunchScreen_Generation = YES;
				IPHONEOS_DEPLOYMENT_TARGET = 15.0;
				MARKETING_VERSION = 1.0;
				PRODUCT_BUNDLE_IDENTIFIER = ${q(bundleId)};
				PRODUCT_NAME = "$(TARGET_NAME)";
				SDKROOT = iphoneos;
				TARGETED_DEVICE_FAMILY = ${q('1,2')};
			};
			name = ${name === 21 ? 'Debug' : 'Release'};
		};`;
  const projectSettings = (name) => `
		${id(name)} /* ${name === 11 ? 'Debug' : 'Release'} */ = {
			isa = XCBuildConfiguration;
			buildSettings = {
				ALWAYS_SEARCH_USER_PATHS = NO;
				SDKROOT = iphoneos;
			};
			name = ${name === 11 ? 'Debug' : 'Release'};
		};`;
  return `// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {
	};
	objectVersion = 56;
	objects = {
		${id(1)} /* main.m */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.c.objc; path = main.m; sourceTree = "<group>"; };
		${id(2)} /* Dummy.app */ = {isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = Dummy.app; sourceTree = BUILT_PRODUCTS_DIR; };
		${id(3)} /* main.m in Sources */ = {isa = PBXBuildFile; fileRef = ${id(1)} /* main.m */; };
		${id(4)} /* Sources */ = {isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (${id(3)}); runOnlyForDeploymentPostprocessing = 0; };
		${id(5)} /* Frameworks */ = {isa = PBXFrameworksBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; };
		${id(6)} /* Resources */ = {isa = PBXResourcesBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; };
		${id(7)} /* Root */ = {isa = PBXGroup; children = (${id(1)}, ${id(8)}); sourceTree = "<group>"; };
		${id(8)} /* Products */ = {isa = PBXGroup; children = (${id(2)}); name = Products; sourceTree = "<group>"; };
		${id(9)} /* Dummy */ = {
			isa = PBXNativeTarget;
			buildConfigurationList = ${id(20)};
			buildPhases = (${id(4)}, ${id(5)}, ${id(6)});
			buildRules = ();
			dependencies = ();
			name = Dummy;
			productName = Dummy;
			productReference = ${id(2)};
			productType = "com.apple.product-type.application";
		};
		${id(10)} /* Project object */ = {
			isa = PBXProject;
			attributes = {
				LastUpgradeCheck = 1600;
			};
			buildConfigurationList = ${id(12)};
			compatibilityVersion = "Xcode 14.0";
			developmentRegion = en;
			hasScannedForEncodings = 0;
			knownRegions = (en, Base);
			mainGroup = ${id(7)};
			productRefGroup = ${id(8)};
			projectDirPath = "";
			projectRoot = "";
			targets = (${id(9)});
		};${projectSettings(11)}${projectSettings(13)}
		${id(12)} /* Build configuration list for project */ = {isa = XCConfigurationList; buildConfigurations = (${id(11)}, ${id(13)}); defaultConfigurationIsVisible = 0; defaultConfigurationName = Release; };${targetSettings(21)}${targetSettings(22)}
		${id(20)} /* Build configuration list for target */ = {isa = XCConfigurationList; buildConfigurations = (${id(21)}, ${id(22)}); defaultConfigurationIsVisible = 0; defaultConfigurationName = Release; };
	};
	rootObject = ${id(10)} /* Project object */;
}
`;
}

function writeProject(dir, { teamId, bundleId }) {
  validate({ teamId, bundleId });
  const proj = path.join(dir, 'Dummy.xcodeproj');
  fs.mkdirSync(proj, { recursive: true });
  fs.writeFileSync(path.join(dir, 'main.m'), SOURCE);
  fs.writeFileSync(path.join(proj, 'project.pbxproj'), projectFile({ teamId, bundleId }));
  return proj;
}

function buildArgs({ project, derived, teamId, bundleId, deviceUdid }) {
  return [
    '-project', project,
    '-scheme', 'Dummy',
    '-configuration', 'Debug',
    '-destination', deviceUdid ? `id=${deviceUdid}` : 'generic/platform=iOS',
    '-derivedDataPath', derived,
    '-allowProvisioningUpdates',
    '-allowProvisioningDeviceRegistration',
    `DEVELOPMENT_TEAM=${teamId}`,
    `PRODUCT_BUNDLE_IDENTIFIER=${bundleId}`,
    'CODE_SIGN_STYLE=Automatic',
    'build',
  ];
}

// Newest unexpired profile that allows exactly this bundle ID.
function pickProfile(list, bundleId, teamId) {
  return list
    .filter((p) => !p.expired && p.bundlePattern === bundleId && (!teamId || p.teamId === teamId))
    .sort((a, b) => b.expiresAt - a.expiresAt)[0] || null;
}

const defaults = {
  listProfiles: () => profiles.listProfiles(),
  listIdentities: () => identities.listIdentities(),
  removeProfile: (uuid, opts) => profiles.deleteProfile(uuid, opts),
  build: (args, opts) => runOk('xcodebuild', args, { ...opts, timeoutMs: 15 * 60 * 1000 }),
  installApp: (udid, appPath, opts) => runOk('xcrun', ['devicectl', 'device', 'install', 'app', '--device', udid, appPath], { ...opts, timeoutMs: 300000 }),
};

async function createDummy(opts, deps = defaults) {
  const {
    teamId, bundleId, deviceUdid = '', replace = false, trash, workRoot = os.tmpdir(), signal,
    onProgress = () => {}, log = { info() {}, warn() {}, error() {}, tool() {} },
    process: proc = process,
  } = opts;
  if (proc.platform !== 'darwin') {
    throw new AppError('NOT_MACOS', 'Signing needs macOS', 'Xcode only runs on macOS.');
  }
  validate({ teamId, bundleId });
  const total = STEPS.length;
  const step = (i, message) => {
    if (signal && signal.aborted) throw cancelled();
    onProgress({ stepIndex: i, stepCount: total, step: STEPS[i], status: 'running', percent: Math.round((i / total) * 100), message: message || STEPS[i] });
    log.info(`[placeholder ${i + 1}/${total}] ${message || STEPS[i]}`);
  };

  // Replace: drop the stored copies first so Xcode fetches a fresh profile from Apple.
  // Devices added since the last run are included when a device is chosen.
  if (replace) {
    const old = pickProfile((await deps.listProfiles()).profiles, bundleId, teamId);
    if (old) {
      log.info(`Removing the existing profile ${old.name} before recreating it`);
      await deps.removeProfile(old.uuid, { trash });
    }
  }

  let reused = false;
  let profile = pickProfile((await deps.listProfiles()).profiles, bundleId, teamId);
  if (profile) {
    reused = true;
    log.info(`A valid profile for ${bundleId} already exists: ${profile.name}`);
  } else {
    let work;
    try {
      step(0);
      work = fs.mkdtempSync(path.join(workRoot, 'ipa-swissknife-dummy-'));
      const project = writeProject(work, { teamId, bundleId });
      step(1, 'Waiting for Xcode. It may ask to use your keychain.');
      const derived = path.join(work, 'dd');
      await deps.build(buildArgs({ project, derived, teamId, bundleId, deviceUdid }), { cwd: work, signal, onLine: (l) => log.tool(l) });
      // The device drops a profile when the last app using it is removed, so the
      // placeholder stays installed. Nothing in this app ever uninstalls it.
      if (deviceUdid && deps.installApp) {
        log.info(`Installing the placeholder on ${deviceUdid} and leaving it there`);
        await deps.installApp(deviceUdid, path.join(derived, 'Build', 'Products', 'Debug-iphoneos', 'Dummy.app'), { signal, onLine: (l) => log.tool(l) });
      }
    } finally {
      if (work) fs.rmSync(work, { recursive: true, force: true });
    }
    step(2);
    profile = pickProfile((await deps.listProfiles()).profiles, bundleId, teamId);
    if (!profile) {
      throw new AppError('DUMMY_NO_PROFILE', 'Xcode did not produce a profile', 'The build ended without a profile for this bundle ID. Open the log for the xcodebuild output, and check that the team is signed in under Xcode Settings, Accounts.', bundleId);
    }
  }

  step(3);
  const ids = await deps.listIdentities();
  const identity = ids.find((i) => i.valid && profile.certSha1s.includes(i.sha1));
  if (!identity) {
    throw new AppError('DUMMY_NO_CERT', 'The profile has no usable certificate on this Mac', 'The profile was made for a certificate whose private key is not in this keychain. Create a certificate in Xcode (Settings, Accounts, Manage Certificates) and run this again.', profile.name);
  }
  onProgress({ stepIndex: total - 1, stepCount: total, step: STEPS[total - 1], status: 'done', percent: 100, message: 'Ready' });
  return { bundleId, teamId, reused, profileUuid: profile.uuid, profileName: profile.name, profileType: profile.type, expiresAt: profile.expiresAt, identitySha1: identity.sha1, identityName: identity.name };
}

module.exports = { STEPS, suggestBundleId, validate, writeProject, buildArgs, pickProfile, createDummy };
