// BBDumper v2.0 - Block Blast JS Decryption Dumper
// Robust version: works with stripped binaries via string-reference scanning
// Shows visual confirmation on screen so you KNOW it loaded

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <mach-o/getsect.h>
#import <mach/mach.h>
#import <sys/stat.h>
#import <sys/mman.h>
#import <objc/runtime.h>

#if defined(__arm64__) || defined(__aarch64__)
#import <libkern/OSCacheControl.h>
#endif

#import "fishhook.h"

// ============================================================================
// Configuration
// ============================================================================

static NSString *kDumpDir = nil;
static NSString *kLogFile = nil;
static BOOL gDumpEnabled = YES;
static int gDumpCount = 0;
static int gTotalDumped = 0;

// ============================================================================
// Utility Functions
// ============================================================================

static void initPaths() {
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
    NSString *logEntry = [NSString stringWithFormat:@"[%@] %@\n", [NSDate date], msg];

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

    if ([[NSFileManager defaultManager] fileExistsAtPath:path]) {
        return; // Already dumped
    }

    NSData *data = [NSData dataWithBytes:script length:length];
    [data writeToFile:path atomically:YES];
    gTotalDumped++;
    logMessage(@"[DUMP #%d] %zu bytes -> %@", gTotalDumped, length, fname);
}

// ============================================================================
// Visual Feedback - Show a toast/banner so you KNOW it's working
// ============================================================================

static void showToast(NSString *message) {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIWindow *window = nil;
        for (UIWindowScene *scene in [UIApplication sharedApplication].connectedScenes) {
            if (scene.activationState == UISceneActivationStateForegroundActive) {
                for (UIWindow *w in scene.windows) {
                    if (w.isKeyWindow) {
                        window = w;
                        break;
                    }
                }
            }
        }
        if (!window) return;

        UILabel *toast = [[UILabel alloc] init];
        toast.text = message;
        toast.textColor = [UIColor whiteColor];
        toast.backgroundColor = [[UIColor blackColor] colorWithAlphaComponent:0.85];
        toast.textAlignment = NSTextAlignmentCenter;
        toast.font = [UIFont boldSystemFontOfSize:13];
        toast.numberOfLines = 0;
        toast.layer.cornerRadius = 12;
        toast.clipsToBounds = YES;
        toast.alpha = 0;

        [toast sizeToFit];
        CGFloat padding = 20;
        CGRect frame = toast.frame;
        frame.size.width += padding * 2;
        frame.size.height += padding;
        frame.origin.x = (window.bounds.size.width - frame.size.width) / 2;
        frame.origin.y = window.bounds.size.height - frame.size.height - 100;
        toast.frame = frame;

        [window addSubview:toast];

        [UIView animateWithDuration:0.3 animations:^{
            toast.alpha = 1;
        } completion:^(BOOL finished) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 4 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
                [UIView animateWithDuration:0.5 animations:^{
                    toast.alpha = 0;
                } completion:^(BOOL finished) {
                    [toast removeFromSuperview];
                }];
            });
        }];
    });
}

// ============================================================================
// Hook Targets
// ============================================================================

typedef bool (*evalString_fn)(void *self, const char *script, long long length, void *ret, const char *fileName);
typedef bool (*runScript_fn)(void *self, const void *path, void *ret, const char *fileName);

static evalString_fn orig_evalString = NULL;
static runScript_fn orig_runScript = NULL;

static bool hooked_evalString(void *self, const char *script, long long length, void *ret, const char *fileName) {
    if (script && length > 20) {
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
// ARM64 Inline Hook (works with stripped binaries)
// ============================================================================

#if defined(__arm64__) || defined(__aarch64__)

static kern_return_t makeWritable(void *addr, size_t size) {
    vm_address_t page = (vm_address_t)addr & ~(vm_page_size - 1);
    return vm_protect(mach_task_self(), page, vm_page_size * 2, false,
                      VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
}

static bool hookFunction(void *target, void *replacement, void **original) {
    uint32_t *targetInst = (uint32_t *)target;

    // Allocate trampoline page
    void *trampoline = mmap(NULL, vm_page_size,
                            PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (trampoline == MAP_FAILED) {
        logMessage(@"[ERROR] mmap trampoline failed");
        return false;
    }

    uint32_t *tramp = (uint32_t *)trampoline;

    // Copy first 4 original instructions into trampoline
    tramp[0] = targetInst[0];
    tramp[1] = targetInst[1];
    tramp[2] = targetInst[2];
    tramp[3] = targetInst[3];

    // Jump back to original + 16
    uintptr_t continueAddr = (uintptr_t)target + 16;
    tramp[4] = 0x58000050; // LDR X16, [PC, #8]
    tramp[5] = 0xD61F0200; // BR X16
    *(uintptr_t *)&tramp[6] = continueAddr;

    // Make trampoline executable
    vm_protect(mach_task_self(), (vm_address_t)trampoline, vm_page_size,
               false, VM_PROT_READ | VM_PROT_EXECUTE);
    sys_icache_invalidate(trampoline, vm_page_size);

    *original = trampoline;

    // Patch original to jump to our hook
    kern_return_t kr = makeWritable(target, 16);
    if (kr != KERN_SUCCESS) {
        logMessage(@"[ERROR] vm_protect failed: %d", kr);
        return false;
    }

    targetInst[0] = 0x58000050; // LDR X16, [PC, #8]
    targetInst[1] = 0xD61F0200; // BR X16
    *(uintptr_t *)&targetInst[2] = (uintptr_t)replacement;

    sys_icache_invalidate(target, 16);
    logMessage(@"[HOOK] Patched %p -> %p (trampoline: %p)", target, replacement, trampoline);
    return true;
}

#endif

// ============================================================================
// String-Reference Memory Scanner
// Finds functions by locating their error/log strings in __cstring,
// then finding ADRP+ADD pairs that reference those strings in __text,
// then walking backwards to find the function prologue
// ============================================================================

static uintptr_t getMainImageBase() {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *name = _dyld_get_image_name(i);
        if (name && strstr(name, "fangkuaipintu")) {
            return (uintptr_t)_dyld_get_image_header(i);
        }
    }
    return 0;
}

static intptr_t getMainImageSlide() {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *name = _dyld_get_image_name(i);
        if (name && strstr(name, "fangkuaipintu")) {
            return _dyld_get_image_vmaddr_slide(i);
        }
    }
    return 0;
}

// Search for a C string in the binary's __TEXT,__cstring section
static uintptr_t findStringInBinary(const char *searchStr) {
    uintptr_t base = getMainImageBase();
    intptr_t slide = getMainImageSlide();
    if (!base) return 0;

    const struct mach_header_64 *header = (const struct mach_header_64 *)base;
    uintptr_t cur = base + sizeof(struct mach_header_64);

    for (uint32_t i = 0; i < header->ncmds; i++) {
        struct load_command *lc = (struct load_command *)cur;

        if (lc->cmd == LC_SEGMENT_64) {
            struct segment_command_64 *seg = (struct segment_command_64 *)cur;

            if (strcmp(seg->segname, "__TEXT") == 0 ||
                strcmp(seg->segname, "__DATA") == 0 ||
                strcmp(seg->segname, "__RODATA") == 0) {

                struct section_64 *sect = (struct section_64 *)(cur + sizeof(struct segment_command_64));
                for (uint32_t j = 0; j < seg->nsects; j++) {
                    if (strcmp(sect[j].sectname, "__cstring") == 0 ||
                        strcmp(sect[j].sectname, "__const") == 0) {

                        uintptr_t sectAddr = sect[j].addr + slide;
                        uint64_t sectSize = sect[j].size;

                        // Search for the string
                        const char *data = (const char *)sectAddr;
                        size_t searchLen = strlen(searchStr);

                        for (uint64_t k = 0; k + searchLen < sectSize; k++) {
                            if (memcmp(data + k, searchStr, searchLen) == 0) {
                                logMessage(@"[SCAN] Found string '%s' at %p",
                                           searchStr, (void *)(sectAddr + k));
                                return sectAddr + k;
                            }
                        }
                    }
                }
            }
        }
        cur += lc->cmdsize;
    }
    return 0;
}

// Find an ADRP+ADD instruction pair in __text that references a given address
static uintptr_t findXrefToString(uintptr_t stringAddr) {
    uintptr_t base = getMainImageBase();
    intptr_t slide = getMainImageSlide();
    if (!base) return 0;

    const struct mach_header_64 *header = (const struct mach_header_64 *)base;
    uintptr_t cur = base + sizeof(struct mach_header_64);

    for (uint32_t i = 0; i < header->ncmds; i++) {
        struct load_command *lc = (struct load_command *)cur;

        if (lc->cmd == LC_SEGMENT_64) {
            struct segment_command_64 *seg = (struct segment_command_64 *)cur;

            if (strcmp(seg->segname, "__TEXT") == 0) {
                struct section_64 *sect = (struct section_64 *)(cur + sizeof(struct segment_command_64));
                for (uint32_t j = 0; j < seg->nsects; j++) {
                    if (strcmp(sect[j].sectname, "__text") == 0) {
                        uintptr_t textAddr = sect[j].addr + slide;
                        uint64_t textSize = sect[j].size;
                        uint32_t *insns = (uint32_t *)textAddr;
                        uint64_t insnCount = textSize / 4;

                        // Scan for ADRP + ADD pairs that compute stringAddr
                        for (uint64_t k = 0; k + 1 < insnCount; k++) {
                            uint32_t insn0 = insns[k];
                            uint32_t insn1 = insns[k + 1];

                            // Check for ADRP (opcode: 1xx1 0000 ...)
                            if ((insn0 & 0x9F000000) != 0x90000000) continue;

                            // Decode ADRP: page = PC[31:12] + imm << 12
                            uint64_t immhi = (insn0 >> 5) & 0x7FFFF;
                            uint64_t immlo = (insn0 >> 29) & 0x3;
                            int64_t imm = (int64_t)((immhi << 2) | immlo);
                            if (imm & (1ULL << 20)) imm |= ~((1ULL << 21) - 1); // sign extend

                            uintptr_t pc = textAddr + k * 4;
                            uintptr_t pageBase = (pc & ~0xFFF) + (imm << 12);

                            // Check if next instruction is ADD imm
                            if ((insn1 & 0xFFC00000) == 0x91000000) {
                                uint32_t addImm = (insn1 >> 10) & 0xFFF;
                                uint32_t shift = (insn1 >> 22) & 0x3;
                                if (shift == 1) addImm <<= 12;

                                uintptr_t computedAddr = pageBase + addImm;

                                if (computedAddr == stringAddr) {
                                    logMessage(@"[SCAN] Found ADRP+ADD xref at %p (PC=0x%lx)",
                                               (void *)pc, (unsigned long)pc);
                                    return pc;
                                }
                            }
                        }
                    }
                }
            }
        }
        cur += lc->cmdsize;
    }
    return 0;
}

// Walk backwards from a code reference to find the function start (STP X29, X30, ...)
static uintptr_t findFunctionStart(uintptr_t codeRef) {
    if (!codeRef) return 0;

    uint32_t *insns = (uint32_t *)codeRef;

    // Walk backwards up to 2000 instructions looking for function prologue
    for (int i = 0; i < 2000; i++) {
        uint32_t insn = insns[-i];

        // STP X29, X30, [SP, #imm]! (common function prologue)
        // Encoding: x010 1001 1xxx xxxx x111 0111 1110 1xxx
        if ((insn & 0xFFE00000) == 0xA9800000 || // STP with pre-index
            (insn & 0xFFE00000) == 0xA9A00000 ||
            (insn & 0xFFE00000) == 0xA9B00000 ||
            (insn & 0xFFE00000) == 0xA9BE0000) {
            // Verify it's STP X29, X30 specifically
            uint32_t rt = insn & 0x1F;
            uint32_t rt2 = (insn >> 10) & 0x1F;
            if (rt == 29 && rt2 == 30) {
                uintptr_t funcAddr = (uintptr_t)&insns[-i];
                logMessage(@"[SCAN] Function prologue found at %p (-%d insns from xref)",
                           (void *)funcAddr, i);
                return funcAddr;
            }
        }

        // Also check for SUB SP, SP, #imm (another common prologue)
        // But only if immediately followed by STP
        if ((insn & 0xFF0003FF) == 0xD10003FF) { // SUB SP, SP, #imm
            uintptr_t funcAddr = (uintptr_t)&insns[-i];
            logMessage(@"[SCAN] Function prologue (SUB SP) found at %p (-%d insns from xref)",
                       (void *)funcAddr, i);
            return funcAddr;
        }

        // Check for PACIBSP (pointer auth - common on newer iOS)
        if (insn == 0xD503237F) {
            uintptr_t funcAddr = (uintptr_t)&insns[-i];
            logMessage(@"[SCAN] Function prologue (PACIBSP) found at %p (-%d insns from xref)",
                       (void *)funcAddr, i);
            return funcAddr;
        }
    }
    return 0;
}

// ============================================================================
// Main Hook Installation
// ============================================================================

static void installHooks() {
    logMessage(@"[INIT] === Starting hook installation ===");

    // Step 1: Try symbol lookup first (fast path)
    void *mainHandle = dlopen(NULL, RTLD_NOW);
    if (!mainHandle) {
        logMessage(@"[ERROR] dlopen failed: %s", dlerror());
        showToast(@"❌ BBDumper: dlopen failed");
        return;
    }

    // Log loaded images
    uint32_t imageCount = _dyld_image_count();
    logMessage(@"[INFO] %u images loaded", imageCount);
    for (uint32_t i = 0; i < imageCount; i++) {
        const char *name = _dyld_get_image_name(i);
        if (name && (strstr(name, "fangkuaipintu") || strstr(name, "cocos") || strstr(name, "BBDumper"))) {
            logMessage(@"[IMAGE] %s (slide: 0x%lx)", name, _dyld_get_image_vmaddr_slide(i));
        }
    }

    // Try dlsym first
    const char *evalSymbols[] = {
        "__ZN2se12ScriptEngine10evalStringEPKcxPNS_5ValueEPKc",
        "__ZN2se12ScriptEngine10evalStringEPKclPNS_5ValueEPKc",
        "_ZN2se12ScriptEngine10evalStringEPKcxPNS_5ValueEPKc",
        "_ZN2se12ScriptEngine10evalStringEPKclPNS_5ValueEPKc",
        "__ZN2se12ScriptEngine10evalStringEPKciPNS_5ValueEPKc",
        NULL
    };

    void *evalSym = NULL;
    for (int i = 0; evalSymbols[i]; i++) {
        evalSym = dlsym(mainHandle, evalSymbols[i]);
        if (evalSym) {
            logMessage(@"[FOUND] evalString via dlsym: %s at %p", evalSymbols[i], evalSym);
            break;
        }
    }

    // Step 2: If dlsym fails, do string-reference scanning
    if (!evalSym) {
        logMessage(@"[INFO] Symbols stripped, falling back to string-ref scan...");

        // We know the binary contains: "ScriptEngine::evalString script %s, failed!"
        // and "ScriptEngine::evalString catch exception:"
        // Find those strings, then find the code that references them

        uintptr_t strAddr = findStringInBinary("ScriptEngine::evalString script");
        if (!strAddr) {
            strAddr = findStringInBinary("ScriptEngine::evalString catch");
        }
        if (!strAddr) {
            strAddr = findStringInBinary("evalString");
        }

        if (strAddr) {
            uintptr_t xref = findXrefToString(strAddr);
            if (xref) {
                uintptr_t funcStart = findFunctionStart(xref);
                if (funcStart) {
                    evalSym = (void *)funcStart;
                    logMessage(@"[FOUND] evalString via scan at %p", evalSym);
                }
            }
        }
    }

    // Step 3: Install the hook
    bool evalHooked = false;
    if (evalSym) {
#if defined(__arm64__) || defined(__aarch64__)
        evalHooked = hookFunction(evalSym, (void *)hooked_evalString, (void **)&orig_evalString);
        if (evalHooked) {
            logMessage(@"[SUCCESS] evalString HOOKED at %p", evalSym);
        }
#endif
    } else {
        logMessage(@"[FAIL] Could not find evalString function");
    }

    // Also try to find and hook runScript
    uintptr_t runStrAddr = findStringInBinary("ScriptEngine::runScript script");
    if (!runStrAddr) {
        runStrAddr = findStringInBinary("runScript");
    }

    bool runHooked = false;
    if (runStrAddr) {
        uintptr_t xref = findXrefToString(runStrAddr);
        if (xref) {
            uintptr_t funcStart = findFunctionStart(xref);
            if (funcStart) {
#if defined(__arm64__) || defined(__aarch64__)
                runHooked = hookFunction((void *)funcStart, (void *)hooked_runScript, (void **)&orig_runScript);
                if (runHooked) {
                    logMessage(@"[SUCCESS] runScript HOOKED at %p", (void *)funcStart);
                }
#endif
            }
        }
    }

    // Log Rust decryption symbols too
    void *cfnRead = dlsym(mainHandle, "cfn_read");
    void *cfnPath = dlsym(mainHandle, "cfn_file_path");
    if (cfnRead) logMessage(@"[INFO] cfn_read found at %p", cfnRead);
    if (cfnPath) logMessage(@"[INFO] cfn_file_path found at %p", cfnPath);

    dlclose(mainHandle);

    // Show visual result
    NSString *status;
    if (evalHooked) {
        status = [NSString stringWithFormat:@"✅ BBDumper ACTIVE\nevalString hooked! Dumping JS to:\n%@", kDumpDir];
    } else if (runHooked) {
        status = [NSString stringWithFormat:@"⚠️ BBDumper: runScript hooked only\nDump dir: %@", kDumpDir];
    } else {
        status = @"❌ BBDumper: No hooks installed\nCheck dump.log for details";
    }
    showToast(status);
    logMessage(@"[INIT] === Hook installation complete ===");
    logMessage(@"[INIT] evalString: %@, runScript: %@",
               evalHooked ? @"HOOKED" : @"MISSED",
               runHooked ? @"HOOKED" : @"MISSED");
}

// ============================================================================
// Periodic status update (shows dump count)
// ============================================================================

static void startStatusTimer() {
    // Every 30 seconds, log how many scripts have been dumped
    dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
    dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, 30 * NSEC_PER_SEC), 30 * NSEC_PER_SEC, NSEC_PER_SEC);
    dispatch_source_set_event_handler(timer, ^{
        logMessage(@"[STATUS] %d scripts dumped so far", gTotalDumped);
    });
    dispatch_resume(timer);
}

// ============================================================================
// Constructor
// ============================================================================

__attribute__((constructor))
static void bbdumper_init() {
    @autoreleasepool {
        initPaths();
        ensureDumpDirectory();

        logMessage(@"============================================");
        logMessage(@"  BBDumper v2.0 - Block Blast JS Dumper");
        logMessage(@"  Target: fangkuaipintu-mobile");
        logMessage(@"  Dump dir: %@", kDumpDir);
        logMessage(@"============================================");

        // Delay to ensure all frameworks loaded
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            installHooks();
            startStatusTimer();
        });
    }
}
