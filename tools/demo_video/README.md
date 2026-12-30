# Demo video

`assets/klyvren-demo.mp4` and `assets/klyvren-demo.gif` are made from the real program by the files in this folder. Nothing in the video is typed by hand: `record.py` runs `klyvren` on a sample `.env` file and writes what happened to `data.js`, and `demo.html` shows it with the camera moves and captions.

## Make it again

You need Python 3.9 or newer, Node 22 or newer, a Chromium-based browser (set `BROWSER_PATH` to its program if it is not Edge on Windows) and a video encoder (`ffmpeg`, or `pip install imageio-ffmpeg`).

```
cargo build -p klyvren-cli
python3 tools/demo_video/record.py target/debug/klyvren tools/demo_video/data.js
cd tools/demo_video
npm install --no-save puppeteer-core@26.3.0
node capture.mjs PATH_TO_FFMPEG ../../assets/klyvren-demo.mp4 30
ffmpeg -i ../../assets/klyvren-demo.mp4 -vf "fps=12,scale=820:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=96:stats_mode=diff[p];[b][p]paletteuse=dither=bayer:bayer_scale=4" ../../assets/klyvren-demo.gif
```

`record.py` stops with an error if a step does not behave as the video says (for example, if a changed file were accepted). `data.js` is made fresh each time and is not committed. `node capture.mjs PATH_TO_FFMPEG still.png 30 SECONDS` writes one frame at that time, to check a change.
