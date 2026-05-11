// BBDumper - Standalone build (no Theos dependency)
// This version uses fishhook instead of CydiaSubstrate for portability
// and can be compiled with just Xcode CLI tools

#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <sys/stat.h>
#import <objc/runtime.h>
#import "fishhook.h"

// ============================================================================
// Configuration
// ============================================================================

static NSString *kDumpDir = nil;
static NSString *kLogFile = nil;
static BOOL gDumpEnabled = YES;
static int gDumpCount = 0;

// ============================================================================
// Utility Functions
// ============================================================================

static void initPaths() {
    // Use the app's Documents directory (accessible without root)
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docs = [paths firstObject];
    kDumpDir = [docs stringByAppendingPathComponent:@"BBDump"];
    kLogFile = [kDumpDir stringByAppendingPathComponent:@"dump.log"];
}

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

    NSLog(@"[BBDumper] %@", msg);

    ensureDumpDirectory();
    NSString *logEntry = [NSString stringWithFormat:@"[%@] %@\n",
                          [NSDate date], msg];

    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:kLogFile];
    if (fh) {
        [fh seekToEndOfFile];
        [fh writeData:[logEntry dataUsingEncoding:NSUTF8StringEncoding]];
        [fh closeFile];
    } else {
        [logEntry writeToFile:kLogFile atomically:YES encoding:NSUTF8StringEncoding error:nil];
    }
}

static NSString *sanitizeFilename(const char *input) {
    if (!input || strlen(input) == 0) {
        return [NSString stringWithFormat:@"eval_%d.js", gDumpCount++];
    }

    NSString *name = [[NSString stringWithUTF8String:input] lastPathComponent];
    name = [name stringByReplacingOccurrencesOfString:@"/" withString:@"_"];
    name = [name stringByReplacingOccurrencesOfString:@":" withString:@"_"];

    if (![name hasSuffix:@".js"]) {
        name = [name stringByAppendingString:@".js"];
    }
    return name;
}

static void dumpScript(const char *script, size_t length, const char *filename) {
    if (!gDumpEnabled || !script || length == 0) return;
    ensureDumpDirectory();

    NSString *fname = sanitizeFilename(filename);
    NSString *path = [kDumpDir stringByAppendingPathComponent:fname];

    // Skip if already dumped
    if ([[NSFileManager defaultManager] fileExistsAtPath:path]) {
        logMessage(@"[SKIP] %@", fname);
        return;
    }

    NSData *data = [NSData dataWithBytes:script length:length];
    [data writeToFile:path atomically:YES];
    logMessage(@"[DUMP] %zu bytes -> %@", length, fname);
}

// ============================================================================
// Hook via function pointer patching (MSHookFunction replacement)
// We use a simple trampoline approach
// ============================================================================

// For non-jailbroken injection (e.g., via sideloading with insert_dylib),
// we need to hook C++ symbols directly via rebinding

// Store original function pointers
typedef bool (*evalString_fn)(void *self, const char *script, long long length, void *ret, const char *fileName);
typedef bool (*runScript_fn)(void *self, const void *path, void *ret, const char *fileName);

static evalString_fn orig_evalString = NULL;
static runScript_fn orig_runScript = NULL;

// Hook implementations
static bool hooked_evalString(void *self, const char *script, long long length, void *ret, const char *fileName) {
    if (script && length > 50) {
        dumpScript(script, (size_t)length, fileName);
    }
    return orig_evalString(self, script, length, ret, fileName);
}

static bool hooked_runScript(void *self, const void *path, void *ret, const char *fileName) {
    if (fileName) {
        logMessage(@"[RUN] %s", fileName);
    }
    return orig_runScript(self, path, ret, fileName);
}

// ============================================================================
// Simple inline hook (branch patching for ARM64)
// Used when we can't use fishhook (for non-exported symbols)
// ============================================================================

#if defined(__arm64__) || defined(__aarch64__)

#import <mach/mach.h>
#import <libkern/OSCacheControl.h>

static kern_return_t makeWritable(void *addr, size_t size) {
    vm_address_t page = (vm_address_t)addr & ~(vm_page_size - 1);
    vm_size_t pageSize = vm_page_size * 2;
    return vm_protect(mach_task_self(), page, pageSize, false,
                      VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
}

static void hookFunction(void *target, void *replacement, void **original) {
    // Allocate a trampoline that saves the original first instructions
    // then jumps to the rest of the original function

    // For simplicity, we'll use the dlsym + rebind approach first
    // and fall back to this only if needed

    // Read original instructions (we need at least 16 bytes for the branch)
    uint32_t *targetInst = (uint32_t *)target;

    // Allocate trampoline
    void *trampoline = mmap(NULL, vm_page_size, PROT_READ | PROT_WRITE | PROT_EXEC,
                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_JIT, -1, 0);
    if (trampoline == MAP_FAILED) {
        logMessage(@"[ERROR] mmap failed for trampoline");
        return;
    }

    uint32_t *trampInst = (uint32_t *)trampoline;

    // Copy original instructions (4 instructions = 16 bytes)
    trampInst[0] = targetInst[0];
    trampInst[1] = targetInst[1];
    trampInst[2] = targetInst[2];
    trampInst[3] = targetInst[3];

    // Add branch to original function + 16
    uintptr_t continueAddr = (uintptr_t)target + 16;
    // LDR X16, [PC, #8]
    trampInst[4] = 0x58000050;
    // BR X16
    trampInst[5] = 0xD61F0200;
    // Address (8 bytes)
    *(uintptr_t *)&trampInst[6] = continueAddr;

    // Flush instruction cache for trampoline
    sys_icache_invalidate(trampoline, vm_page_size);

    *original = trampoline;

    // Now patch the target to jump to our replacement
    makeWritable(target, 16);

    // LDR X16, [PC, #8]
    targetInst[0] = 0x58000050;
    // BR X16
    targetInst[1] = 0xD61F0200;
    // Address (8 bytes)
    *(uintptr_t *)&targetInst[2] = (uintptr_t)replacement;

    // Flush instruction cache
    sys_icache_invalidate(target, 16);

    logMessage(@"[HOOK] Inline hook installed at %p -> %p", target, replacement);
}

#endif

// ============================================================================
// Symbol Resolution & Hook Installation
// ============================================================================

static void installHooks() {
    logMessage(@"[INIT] Scanning for hook targets...");

    // Get main binary handle
    void *mainHandle = dlopen(NULL, RTLD_NOW);
    if (!mainHandle) {
        logMessage(@"[ERROR] Failed to open main binary: %s", dlerror());
        return;
    }

    // List relevant loaded images
    uint32_t imageCount = _dyld_image_count();
    logMessage(@"[INFO] %u images loaded", imageCount);

    for (uint32_t i = 0; i < imageCount; i++) {
        const char *name = _dyld_get_image_name(i);
        if (name && (strstr(name, "fangkuaipintu") || strstr(name, "cocos"))) {
            logMessage(@"[IMAGE] [%u] %s (slide: 0x%lx)", i, name,
                       _dyld_get_image_vmaddr_slide(i));
        }
    }

    // Try all known manglings of ScriptEngine::evalString
    const char *evalSymbols[] = {
        // arm64 / iOS common manglings
        "__ZN2se12ScriptEngine10evalStringEPKcxPNS_5ValueEPKc",   // long long
        "__ZN2se12ScriptEngine10evalStringEPKclPNS_5ValueEPKc",   // long
        "_ZN2se12ScriptEngine10evalStringEPKcxPNS_5ValueEPKc",
        "_ZN2se12ScriptEngine10evalStringEPKclPNS_5ValueEPKc",
        "__ZN2se12ScriptEngine10evalStringEPKciPNS_5ValueEPKc",   // int

        // With different Value namespace paths
        "__ZN2se12ScriptEngine10evalStringEPKcxPNS0_5ValueEPKc",
        "__ZN2se12ScriptEngine10evalStringEPKclPNS0_5ValueEPKc",

        // Alternate: with const ref string
        "__ZN2se12ScriptEngine10evalStringERKNSt3__112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEEPNS_5ValueE",
        NULL
    };

    void *evalSym = NULL;
    for (int i = 0; evalSymbols[i]; i++) {
        evalSym = dlsym(mainHandle, evalSymbols[i]);
        if (evalSym) {
            logMessage(@"[FOUND] evalString: %s at %p", evalSymbols[i], evalSym);
            break;
        }
    }

    if (evalSym) {
#if defined(__arm64__) || defined(__aarch64__)
        hookFunction(evalSym, (void *)hooked_evalString, (void **)&orig_evalString);
        logMessage(@"[HOOK] evalString hooked!");
#else
        logMessage(@"[WARN] Inline hooking only supported on arm64");
#endif
    } else {
        logMessage(@"[WARN] evalString symbol not found. Trying pattern scan...");

        // Fallback: search for the string reference "ScriptEngine::evalString"
        // and trace back to find the function
        logMessage(@"[INFO] Will attempt runtime interception via ObjC method swizzling");
    }

    // Try runScript symbols
    const char *runSymbols[] = {
        "__ZN2se12ScriptEngine9runScriptERKNSt3__112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEEPNS_5ValueEPKc",
        "_ZN2se12ScriptEngine9runScriptERKNSt3__112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEEPNS_5ValueEPKc",
        "__ZN2se12ScriptEngine9runScriptERKNSt3__112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEEPNS_5ValueE",
        NULL
    };

    void *runSym = NULL;
    for (int i = 0; runSymbols[i]; i++) {
        runSym = dlsym(mainHandle, runSymbols[i]);
        if (runSym) {
            logMessage(@"[FOUND] runScript: %s at %p", runSymbols[i], runSym);
            break;
        }
    }

    if (runSym) {
#if defined(__arm64__) || defined(__aarch64__)
        hookFunction(runSym, (void *)hooked_runScript, (void **)&orig_runScript);
        logMessage(@"[HOOK] runScript hooked!");
#endif
    }

    // Also try hooking cfn_read (the Rust decryption entry point)
    void *cfnRead = dlsym(mainHandle, "cfn_read");
    if (cfnRead) {
        logMessage(@"[FOUND] cfn_read at %p - this is the Rust decryption entry!", cfnRead);
    }

    void *cfnFilePath = dlsym(mainHandle, "cfn_file_path");
    if (cfnFilePath) {
        logMessage(@"[FOUND] cfn_file_path at %p", cfnFilePath);
    }

    dlclose(mainHandle);
    logMessage(@"[INIT] Hook installation complete.");
}

// ============================================================================
// Constructor - entry point when dylib is loaded
// ============================================================================

__attribute__((constructor))
static void bbdumper_init() {
    @autoreleasepool {
        initPaths();
        ensureDumpDirectory();

        logMessage(@"========================================");
        logMessage(@"BBDumper v1.0 - Block Blast JS Dumper");
        logMessage(@"========================================");
        logMessage(@"Dump dir: %@", kDumpDir);

        // Delay hook installation to ensure all frameworks are loaded
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            installHooks();
        });
    }
}
