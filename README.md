# BBDumper

Block Blast (fangkuaipintu-mobile) JS decryption dumper. Hooks into the Cocos2d-x ScriptEngine to intercept and save all decrypted JavaScript game logic before it gets executed.

## What It Does

The game encrypts its JavaScript source files with **AES-128/256-GCM** + **zlib/zstd** compression, wrapped in a custom `HEK:` header format (implemented in a Rust `decrypt_lib`). This dylib hooks `ScriptEngine::evalString` and `ScriptEngine::runScript` to capture the plaintext JS **after** decryption, dumping each file to the device.

## Game Architecture

| Component | Details |
|-----------|---------|
| Engine | Cocos Creator / Cocos2d-x (JSB) |
| JS Runtime | Hermes |
| Encryption | AES-128-GCM / AES-256-GCM |
| Compression | zlib / zstd |
| Header Format | `HEK:` (ConfusionBundle) |
| Decrypt Library | Rust (`decrypt_lib`) |
| Binary | `fangkuaipintu-mobile` (~75MB ARM64) |

## Building

### GitHub Actions (Recommended)
Push to GitHub and the workflow will automatically build the dylib. Download the artifact from the Actions tab.

### Local (macOS with Xcode)
```bash
cd BBDumper
SDK=$(xcrun --sdk iphoneos --show-sdk-path)

xcrun -sdk iphoneos clang -arch arm64 -isysroot "$SDK" -miphoneos-version-min=14.0 -O2 -c fishhook.c -o fishhook.o
xcrun -sdk iphoneos clang -arch arm64 -isysroot "$SDK" -miphoneos-version-min=14.0 -O2 -fobjc-arc -c BBDumper.m -o BBDumper.o
xcrun -sdk iphoneos clang -arch arm64 -isysroot "$SDK" -miphoneos-version-min=14.0 -shared -o BBDumper.dylib fishhook.o BBDumper.o -framework Foundation -framework UIKit -lSystem

codesign --force --sign - --timestamp=none BBDumper.dylib
```

## Usage

### With Jailbreak (Substrate/Substitute)
1. Copy `BBDumper.dylib` to `/Library/MobileSubstrate/DynamicLibraries/`
2. Copy `BBDumper.plist` alongside it
3. Restart the app
4. Dumped JS files appear in `/var/mobile/Documents/BBDump/`

### With Sideloading (insert_dylib)
1. Extract the IPA
2. Run: `insert_dylib --strip-codesig --all-yes BBDumper.dylib Payload/fangkuaipintu-mobile.app/fangkuaipintu-mobile`
3. Re-sign and install the modified IPA
4. Dumped JS files appear in the app's Documents/BBDump/ folder

### Reading Dumps
After running the game for a bit (let it load fully):
```bash
# On device via SSH
ls -la /var/mobile/Documents/BBDump/
cat /var/mobile/Documents/BBDump/dump.log

# Or copy to computer
scp -r root@<device>:/var/mobile/Documents/BBDump/ ./dumped_js/
```

## Files

| File | Purpose |
|------|---------|
| `BBDumper.m` | Main hook source (standalone, no Theos needed) |
| `Tweak.xm` | Alternative Theos/Logos version (needs CydiaSubstrate) |
| `fishhook.c/h` | Facebook's Mach-O symbol rebinding library |
| `BBDumper.plist` | Bundle filter for substrate injection |
| `Makefile` | Theos build (alternative to Actions) |
| `control` | Debian package metadata |

## Next Steps

Once JS is dumped, we'll:
1. Analyze the game logic (scoring, block placement, etc.)
2. Build the **Block Blast Recommended Spot Viewer** overlay
3. Create a modified dylib that injects our analysis code
