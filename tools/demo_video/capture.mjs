// Draws demo.html frame by frame in an installed Chromium-based browser (set
// BROWSER_PATH to its program; Edge on Windows is the default) and sends the
// frames to the video encoder. See README.md in this folder.
import puppeteer from "puppeteer-core";
import { spawn } from "node:child_process";
import { pathToFileURL } from "node:url";
import path from "node:path";

const [, , ffmpegPath, outputPath, framesPerSecondText = "30", onlyTimeText] = process.argv;
const framesPerSecond = Number(framesPerSecondText);
const edge = process.env.BROWSER_PATH ?? "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe";
const page_url = pathToFileURL(path.resolve("demo.html")).href;

const browser = await puppeteer.launch({ executablePath: edge, headless: true, args: ["--disable-gpu", "--font-render-hinting=none"] });
const page = await browser.newPage();
await page.setViewport({ width: 1920, height: 1080, deviceScaleFactor: 1 });
await page.goto(page_url);
await page.waitForFunction("typeof window.renderAt === 'function'");
const duration = await page.evaluate("window.demoDuration");

if (onlyTimeText !== undefined) {
  // One still frame, to look at.
  await page.evaluate((t) => window.renderAt(t), Number(onlyTimeText));
  await page.screenshot({ path: outputPath });
  await browser.close();
  process.exit(0);
}

const encoder = spawn(ffmpegPath, [
  "-y", "-f", "image2pipe", "-framerate", String(framesPerSecond), "-i", "-",
  "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "18", "-preset", "slow", "-movflags", "+faststart", outputPath,
], { stdio: ["pipe", "inherit", "inherit"] });

const frameCount = Math.round(duration * framesPerSecond);
for (let frame = 0; frame < frameCount; frame++) {
  await page.evaluate((t) => window.renderAt(t), frame / framesPerSecond);
  const image = await page.screenshot({ type: "jpeg", quality: 95 });
  if (!encoder.stdin.write(image)) await new Promise((resolve) => encoder.stdin.once("drain", resolve));
}
encoder.stdin.end();
await new Promise((resolve) => encoder.on("close", resolve));
await browser.close();
console.log("wrote", outputPath, frameCount, "frames");
