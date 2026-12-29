const path = require("node:path");
const { execFileSync } = require("node:child_process");
const { fuseProblems, writeFuses } = require("./fuses.cjs");

/**
 * electron-builder afterPack hook, the only writer of the fuses. Runs before code signing, so
 * that signed macOS/Windows releases seal the hardened binary. The build fails unless all six
 * read back as required.
 */
exports.default = async function afterPack(context) {
  const { electronPlatformName, appOutDir, packager } = context;
  const productFilename = packager.appInfo.productFilename;

  let binaryPath;
  if (electronPlatformName === "darwin") {
    binaryPath = path.join(appOutDir, `${productFilename}.app`);
  } else if (electronPlatformName === "win32") {
    binaryPath = path.join(appOutDir, `${productFilename}.exe`);
  } else {
    binaryPath = path.join(appOutDir, packager.executableName || productFilename);
  }

  await writeFuses(binaryPath);

  // For local unsigned macOS arm64 builds, flipping fuses invalidates the ad-hoc
  // Mach-O signature; re-sign ad-hoc so the bundle launches cleanly.
  if (
    electronPlatformName === "darwin" &&
    !process.env.CSC_LINK &&
    !process.env.CSC_NAME &&
    !process.env.APPLE_ID
  ) {
    execFileSync("codesign", ["--force", "--deep", "--sign", "-", binaryPath], {
      stdio: "inherit",
    });
  }

  const problems = await fuseProblems(binaryPath);
  if (problems.length > 0) throw new Error(`Electron fuses do not read back: ${problems.join("; ")}`);
  console.log(`  • read back all required Electron fuses  file=${binaryPath}`);
};
