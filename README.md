![Petit Planet 60 FPS Unlocker](banner.png)

# Petit Planet 60 FPS Unlocker

A lightweight Zygisk module that bypasses the default 30 FPS cap in **Petit Planet** (`com.HoYoverse.Planet`) and locks it to a steady **60 FPS**.

## Notes & Features
- **Pairip-Safe:** Modifies the frame rate variable directly in RAM (`libunity.so`) without touching `.text` code segments, avoiding integrity check triggers.
- **Zero Overhead:** Runs without writing log files or doing background storage I/O.
- **Chipset Agnostic:** Works on both Snapdragon and MediaTek devices as long as the system runs on `arm64-v8a` and the game build matches the target offset.

## Requirements
- Rooted Android device (`arm64-v8a` architecture)
- **Zygisk** enabled (Magisk built-in Zygisk, Zygisk Next, or ReZygisk)
- Screen refresh rate set to at least 60Hz (if you use stock ROMs like HyperOS/ColorOS, make sure the built-in game booster isn't throttling the app)

## Installation
1. Go to the [**Releases**](https://github.com/skirklev/PetitPlanetFPSUnlocker/releases/latest) page and download **`PetitPlanetFPSUnlocker.zip`**.
2. Open **KernelSU**, **KernelSU-Next**, **APatch**, or **Magisk**, then flash the downloaded `.zip` file.
3. Reboot your device and launch *Petit Planet*.

## Credits
- Author: **17 for 26.**
- Built with [Zygisk](https://github.com/topjohnwu/zygisk-module-sample)

## License
Released into the public domain under [The Unlicense](LICENSE).
