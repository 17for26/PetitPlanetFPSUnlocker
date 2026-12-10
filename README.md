![Petit Planet 60 FPS Unlocker](banner.png)

# Petit Planet 60 FPS Unlocker

A lightweight **Android Zygisk module** for **Magisk**, **KernelSU**, **KernelSU-Next**, and **APatch** that bypasses the default 30 FPS cap in **Petit Planet** (`com.HoYoverse.Planet`) and locks it to a steady **60 FPS**.

## Notes & Features
- **Direct Memory Patch:** Modifies the target frame rate variable directly in the writable data segment of `libunity.so` without altering `.text` executable code or using inline hooks.
- **Zero-Log Release:** Release builds compile with logging stripped out and perform no background storage I/O.
- **Chipset Agnostic:** Works on both Snapdragon and MediaTek devices running `arm64-v8a`, provided the game version matches the target offset.

## Requirements
- Rooted Android device (`arm64-v8a` architecture)
- **Zygisk** enabled (Magisk built-in Zygisk, Zygisk Next, or ReZygisk)
- Screen refresh rate set to at least 60Hz (on stock ROMs like HyperOS or ColorOS, ensure the built-in game booster is not throttling the app)

## Installation
1. Go to the [**Releases**](https://github.com/17for26/PetitPlanetFPSUnlocker/releases/latest) page and download **`PetitPlanetFPSUnlocker.zip`**.
2. Open **KernelSU**, **KernelSU-Next**, **APatch**, or **Magisk**, then flash the downloaded `.zip` file.
3. Reboot your device and launch *Petit Planet*.

## Disclaimer
Modifying game memory at runtime carries inherent risks against game terms of service. Use this module at your own discretion and responsibility.

## Credits
- Author: **17 for 26.**
- Built with [Zygisk](https://github.com/topjohnwu/zygisk-module-sample)

## License
Licensed under the [MIT License](LICENSE).
