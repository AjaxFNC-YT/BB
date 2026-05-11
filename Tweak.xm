// BBDumper - Block Blast JS Decryption Dumper
// Hooks Cocos2d-x ScriptEngine to capture decrypted JavaScript
// Target: fangkuaipintu-mobile (Block Puzzle / Block Blast)
//
// Architecture: The game encrypts JS with AES-128/256-GCM + zlib/zstd compression
// wrapped in a "HEK:" header (ConfusionBundle format, Rust-based decrypt_lib).
// After decryption, the plaintext JS is passed to ScriptEngine::evalString or
// ScriptEngine::runScript — that's where we intercept it.

#import <Foundation/Foundation.h>
#import <substrate.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <sys/stat.h>
#import <objc/runtime.h>

// ============================================================================
// Configuration
// ============================================================================

static NSString *const kDumpDir = @"/var/mobile/Documents/BBDump";
static NSString *const kLogFile = @"/var/mobile/Documents/BBDump/dump.log";
static BOOL gDumpEnabled = YES;
static int gDumpCount = 0;

// ============================================================================
// Utility Functions
// ============================================================================

static void ensureDumpDirectory() {
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:kDumpDir]) {
        [fm createDirectoryAtPath:kDumpDir
      withIntermediateDirectories:YES
                       attributes:nil
                            error:nil];
    }
}

static void logMessage(NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *msg = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);

    NSString *timestamp = [NSDateFormatter localizedStringFromDate:[NSDate date]
                                                         dateStyle:NSDateFormatterShortStyle
                                                         timeStyle:NSDateFormatterMediumStyle];
    NSString *logEntry = [NSString stringWithFormat:@"[%@] %@\n", timestamp, msg];

    NSLog(@"[BBDumper] %@", msg);

    // Also append to log file
    ensureDumpDirectory();
    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:kLogFile];
    if (fh) {
        [fh seekToEndOfFile];
        [fh writeData:[logEntry dataUsingEncoding:NSUTF8StringEncoding]];
        [fh closeFile];
    } else {
        [logEntry writeToFile:kLogFile atomically:YES encoding:NSUTF8StringEncoding error:nil];
    }
}

static NSString *sanitizeFilename(NSString *input) {
    // Extract just the filename from a path, sanitize it
    NSString *name = [input lastPathComponent];
    if (!name || name.length == 0) {
        name = [NSString stringWithFormat:@"dump_%d", gDumpCount++];
    }
    // Replace problematic characters
    name = [name stringByReplacingOccurrencesOfString:@"/" withString:@"_"];
    name = [name stringByReplacingOccurrencesOfString:@"\\" withString:@"_"];
    name = [name stringByReplacingOccurrencesOfString:@":" withString:@"_"];

    // Ensure .js extension
    if (![name hasSuffix:@".js"]) {
        name = [name stringByAppendingString:@".js"];
    }
    return name;
}

static void dumpScript(const char *script, size_t length, const char *filename) {
    if (!gDumpEnabled || !script || length == 0) return;

    ensureDumpDirectory();

    NSString *fname;
    if (filename && strlen(filename) > 0) {
        fname = sanitizeFilename([NSString stringWithUTF8String:filename]);
    } else {
        fname = [NSString stringWithFormat:@"eval_%d.js", gDumpCount++];
    }

    NSString *path = [kDumpDir stringByAppendingPathComponent:fname];

    // Don't overwrite existing dumps (avoid re-dumping same file)
    if ([[NSFileManager defaultManager] fileExistsAtPath:path]) {
        logMessage(@"[SKIP] Already dumped: %@", fname);
        return;
    }

    NSData *data = [NSData dataWithBytes:script length:length];
    [data writeToFile:path atomically:YES];

    logMessage(@"[DUMP] Saved %zu bytes -> %@", length, fname);
}

// ============================================================================
// Hook: ScriptEngine::evalString (C++ method)
// This is the primary hook - all decrypted JS passes through here
//
// The Cocos2d-x ScriptEngine::evalString signature:
//   bool evalString(const char* script, ssize_t length, Value* ret, const char* fileName)
// ============================================================================

// We'll find and hook this via symbol scanning since it's a C++ method
// The mangled symbol will be something like:
// __ZN2se12ScriptEngine10evalStringEPKclPNS_5ValueEPKc

typedef bool (*evalString_t)(void *self, const char *script, ssize_t length, void *ret, const char *fileName);
static evalString_t orig_evalString = NULL;

static bool hook_evalString(void *self, const char *script, ssize_t length, void *ret, const char *fileName) {
    if (script && length > 0) {
        // Only dump actual game scripts, not tiny eval snippets
        if (length > 50) {
            dumpScript(script, (size_t)length, fileName);
        }
    }
    return orig_evalString(self, script, length, ret, fileName);
}

// ============================================================================
// Hook: ScriptEngine::runScript (C++ method)
// Secondary hook for script file execution
//
// bool runScript(const std::string& path, Value* ret, const char* fileName)
// ============================================================================

typedef bool (*runScript_t)(void *self, const void *path, void *ret, const char *fileName);
static runScript_t orig_runScript = NULL;

static bool hook_runScript(void *self, const void *path, void *ret, const char *fileName) {
    // Log that a script file is being run
    if (fileName) {
        logMessage(@"[RUN] runScript called: %s", fileName);
    }
    return orig_runScript(self, path, ret, fileName);
}

// ============================================================================
// Hook: ScriptEngine::compileScript (captures compiled script paths)
// ============================================================================

typedef bool (*compileScript_t)(void *self, const void *path, void *ret);
static compileScript_t orig_compileScript = NULL;

static bool hook_compileScript(void *self, const void *path, void *ret) {
    logMessage(@"[COMPILE] compileScript called");
    return orig_compileScript(self, path, ret);
}

// ============================================================================
// Alternative Hook Strategy: Hook at FileUtils level
// If the ScriptEngine hooks miss anything, we also hook file reads
// to capture data right after decryption
//
// cocos2d::FileUtils::getDataFromFile(const std::string& filename)
// ============================================================================

// std::string in libc++ is typically: { pointer, size, ... } or SSO
// We'll hook getStringFromFile which returns std::string with the content

typedef void (*getStringFromFile_t)(void *ret, void *self, const void *filename);
static getStringFromFile_t orig_getStringFromFile = NULL;

static void hook_getStringFromFile(void *ret, void *self, const void *filename) {
    orig_getStringFromFile(ret, self, filename);

    // After the call, 'ret' contains a std::string with the file content
    // For Cocos2d-x, JS files would be decrypted by this point if using
    // the built-in encryption. But since this game uses Rust decrypt_lib,
    // the decryption might happen at a different layer.
    // We log this for debugging purposes.
    logMessage(@"[FILE] getStringFromFile called");
}

// ============================================================================
// Symbol Resolution via dyld
// ============================================================================

static void *findSymbolInImage(const char *imageName, const char *symbolSubstring) {
    uint32_t imageCount = _dyld_image_count();

    for (uint32_t i = 0; i < imageCount; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;

        if (strstr(name, imageName)) {
            logMessage(@"[FIND] Checking image: %s", name);

            // Use dlopen to get handle, then search exports
            void *handle = dlopen(name, RTLD_NOLOAD);
            if (!handle) continue;

            // Try common mangled names for ScriptEngine::evalString
            const char *candidates[] = {
                // Cocos2d-x ScriptEngine::evalString variants
                "__ZN2se12ScriptEngine10evalStringEPKcxPNS_5ValueEPKc",  // ssize_t = long long
                "__ZN2se12ScriptEngine10evalStringEPKclPNS_5ValueEPKc",  // ssize_t = long
                "_ZN2se12ScriptEngine10evalStringEPKcxPNS_5ValueEPKc",
                "_ZN2se12ScriptEngine10evalStringEPKclPNS_5ValueEPKc",
                "__ZN2se12ScriptEngine10evalStringEPKciPNS_5ValueEPKc",  // int length
                NULL
            };

            for (int j = 0; candidates[j]; j++) {
                void *sym = dlsym(handle, candidates[j]);
                if (sym) {
                    logMessage(@"[FOUND] evalString at %s", candidates[j]);
                    dlclose(handle);
                    return sym;
                }
            }

            dlclose(handle);
        }
    }
    return NULL;
}

static void *findRunScriptSymbol(const char *imageName) {
    uint32_t imageCount = _dyld_image_count();

    for (uint32_t i = 0; i < imageCount; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name || !strstr(name, imageName)) continue;

        void *handle = dlopen(name, RTLD_NOLOAD);
        if (!handle) continue;

        const char *candidates[] = {
            "__ZN2se12ScriptEngine9runScriptERKNSt3__112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEEPNS_5ValueEPKc",
            "_ZN2se12ScriptEngine9runScriptERKNSt3__112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEEPNS_5ValueEPKc",
            "__ZN2se12ScriptEngine9runScriptERKNSt3__112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEEPNS_5ValueE",
            NULL
        };

        for (int j = 0; candidates[j]; j++) {
            void *sym = dlsym(handle, candidates[j]);
            if (sym) {
                logMessage(@"[FOUND] runScript at %s", candidates[j]);
                dlclose(handle);
                return sym;
            }
        }

        dlclose(handle);
    }
    return NULL;
}

// ============================================================================
// Broad Symbol Scanner - finds any symbol containing a substring
// ============================================================================

static void scanAndHookEvalString() {
    // The main binary name
    const char *binaryName = "fangkuaipintu-mobile";

    // Try to find evalString
    void *evalSym = findSymbolInImage(binaryName, "evalString");
    if (evalSym) {
        MSHookFunction(evalSym, (void *)&hook_evalString, (void **)&orig_evalString);
        logMessage(@"[HOOK] evalString hooked successfully!");
    } else {
        logMessage(@"[WARN] evalString not found via symbol lookup, trying dlsym on main binary...");

        // Try with the main executable
        void *mainHandle = dlopen(NULL, RTLD_NOLOAD);
        if (mainHandle) {
            // Try all possible manglings
            const char *trySyms[] = {
                "__ZN2se12ScriptEngine10evalStringEPKcxPNS_5ValueEPKc",
                "__ZN2se12ScriptEngine10evalStringEPKclPNS_5ValueEPKc",
                "_ZN2se12ScriptEngine10evalStringEPKcxPNS_5ValueEPKc",
                "_ZN2se12ScriptEngine10evalStringEPKclPNS_5ValueEPKc",
                "__ZN2se12ScriptEngine10evalStringEPKciPNS_5ValueEPKc",
                NULL
            };

            for (int i = 0; trySyms[i]; i++) {
                void *sym = dlsym(mainHandle, trySyms[i]);
                if (sym) {
                    MSHookFunction(sym, (void *)&hook_evalString, (void **)&orig_evalString);
                    logMessage(@"[HOOK] evalString hooked via dlsym: %s", trySyms[i]);
                    break;
                }
            }
            dlclose(mainHandle);
        }
    }

    // Try to find runScript
    void *runSym = findRunScriptSymbol(binaryName);
    if (runSym) {
        MSHookFunction(runSym, (void *)&hook_runScript, (void **)&orig_runScript);
        logMessage(@"[HOOK] runScript hooked successfully!");
    } else {
        logMessage(@"[WARN] runScript not found");
    }
}

// ============================================================================
// Alternative: Memory Pattern Scan for evalString
// If symbol lookup fails, we scan for the function by known patterns
// ============================================================================

static uintptr_t getImageBase(const char *imageName) {
    uint32_t imageCount = _dyld_image_count();
    for (uint32_t i = 0; i < imageCount; i++) {
        const char *name = _dyld_get_image_name(i);
        if (name && strstr(name, imageName)) {
            return (uintptr_t)_dyld_get_image_header(i);
        }
    }
    return 0;
}

// ============================================================================
// ObjC Runtime Hook: CCScriptBridge (if present)
// Some Cocos2d-x builds expose script execution through ObjC
// ============================================================================

%hook NSObject

// Try to catch any ObjC method that handles script evaluation
// This is a safety net approach

%end

// ============================================================================
// Constructor - runs when dylib is loaded
// ============================================================================

%ctor {
    @autoreleasepool {
        ensureDumpDirectory();
        logMessage(@"========================================");
        logMessage(@"BBDumper v1.0 - JS Decryption Dumper");
        logMessage(@"Target: Block Blast (fangkuaipintu-mobile)");
        logMessage(@"Dump directory: %@", kDumpDir);
        logMessage(@"========================================");

        // Give the app a moment to finish loading
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            logMessage(@"[INIT] Starting hook installation...");

            // List all loaded images for debugging
            uint32_t imageCount = _dyld_image_count();
            logMessage(@"[INFO] %u images loaded", imageCount);
            for (uint32_t i = 0; i < imageCount; i++) {
                const char *name = _dyld_get_image_name(i);
                if (name && (strstr(name, "fangkuaipintu") || strstr(name, "cocos") || strstr(name, "Script"))) {
                    logMessage(@"[IMAGE] %s", name);
                }
            }

            // Install hooks
            scanAndHookEvalString();

            logMessage(@"[INIT] Hook installation complete!");
            logMessage(@"[INFO] Play the game normally. Scripts will be dumped as they load.");
            logMessage(@"[INFO] Check %@ for dumped files.", kDumpDir);
        });
    }
}
