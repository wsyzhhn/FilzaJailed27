@import UIKit;
#import <objc/runtime.h>
#import <objc/message.h>
#import <xpc/xpc.h>

#include "kexploit/kexploit_opa334.h"
#include "kexploit/kutils.h"
#include "sandbox_escape.h"
#include "apfs_own.h"
#include "terminus_bridge.h"
#include <sys/mount.h>
#include <sys/stat.h>
#include <fcntl.h>

#pragma mark - Root Helper Hooks

static BOOL hook_isRootHelperAvailable(id self, SEL _cmd) {
    return NO;
}

static int hook_spawnRootHelper(id self, SEL _cmd) { return 0; }
static int hook_spawnRootHelperIfNeeds(id self, SEL _cmd) { return 0; }
static int hook_respawnRootHelper(id self, SEL _cmd) { return 0; }
static void hook_tryLoadFilzaHelper(id self, SEL _cmd) {}
static void hook_createHelperConnectionIfNeeds(id self, SEL _cmd) {}

static int hook_spawnRoot_args_pid(id self, SEL _cmd, id path, id args, int *pid) {
    if (pid) *pid = 0;
    return -1;
}

static id hook_sendObjectWithReplySync(id self, SEL _cmd, id msg) {
    return (id)xpc_null_create();
}

static id hook_sendObjectWithReplySync_fd(id self, SEL _cmd, id msg, int *fd) {
    if (fd) *fd = -1;
    return (id)xpc_null_create();
}

static id hook_sendObjectWithReplySync_fd_logintty(id self, SEL _cmd, id msg, int *fd, BOOL logintty) {
    if (fd) *fd = -1;
    return (id)xpc_null_create();
}

static void hook_sendObjectNoReply(id self, SEL _cmd, id msg) {}

static void hook_sendObjectWithReplyAsync(id self, SEL _cmd, id msg, id queue, id completion) {
    if (completion) { void (^block)(id) = completion; block(nil); }
}

#pragma mark - Zip/Unzip via minizip C API (linked in Filza binary)

// minizip C functions — statically linked in Filza, resolve via dlsym at runtime
#include <dlfcn.h>
typedef void* zipFile64;
typedef void* unzFile64;

// Function pointer types
static zipFile64 (*p_zipOpen64)(const char*, int);
static int (*p_zipOpenNewFileInZip64)(zipFile64, const char*, const void*, const void*, unsigned, const void*, unsigned, const char*, int, int, int);
static int (*p_zipWriteInFileInZip)(zipFile64, const void*, unsigned);
static int (*p_zipCloseFileInZip)(zipFile64);
static int (*p_zipClose)(zipFile64, const char*);
static unzFile64 (*p_unzOpen64)(const char*);
static int (*p_unzGoToFirstFile)(unzFile64);
static int (*p_unzGoToNextFile)(unzFile64);
static int (*p_unzGetCurrentFileInfo64)(unzFile64, void*, char*, unsigned long, void*, unsigned long, char*, unsigned long);
static int (*p_unzOpenCurrentFilePassword)(unzFile64, const char*);
static int (*p_unzReadCurrentFile)(unzFile64, void*, unsigned);
static int (*p_unzCloseCurrentFile)(unzFile64);
static int (*p_unzClose)(unzFile64);

static bool g_minizipLoaded = false;
static void loadMinizip(void) {
    if (g_minizipLoaded) return;
    // RTLD_DEFAULT searches all loaded images including Filza's statically linked minizip
    p_zipOpen64 = dlsym(RTLD_DEFAULT, "zipOpen64");
    p_zipOpenNewFileInZip64 = dlsym(RTLD_DEFAULT, "zipOpenNewFileInZip64");
    p_zipWriteInFileInZip = dlsym(RTLD_DEFAULT, "zipWriteInFileInZip");
    p_zipCloseFileInZip = dlsym(RTLD_DEFAULT, "zipCloseFileInZip");
    p_zipClose = dlsym(RTLD_DEFAULT, "zipClose");
    p_unzOpen64 = dlsym(RTLD_DEFAULT, "unzOpen64");
    p_unzGoToFirstFile = dlsym(RTLD_DEFAULT, "unzGoToFirstFile");
    p_unzGoToNextFile = dlsym(RTLD_DEFAULT, "unzGoToNextFile");
    p_unzGetCurrentFileInfo64 = dlsym(RTLD_DEFAULT, "unzGetCurrentFileInfo64");
    p_unzOpenCurrentFilePassword = dlsym(RTLD_DEFAULT, "unzOpenCurrentFilePassword");
    p_unzReadCurrentFile = dlsym(RTLD_DEFAULT, "unzReadCurrentFile");
    p_unzCloseCurrentFile = dlsym(RTLD_DEFAULT, "unzCloseCurrentFile");
    p_unzClose = dlsym(RTLD_DEFAULT, "unzClose");
    g_minizipLoaded = (p_zipOpen64 && p_unzOpen64);
    NSLog(@"[Tweak] minizip loaded: %d (zip=%p unz=%p)", g_minizipLoaded, p_zipOpen64, p_unzOpen64);
}

static IMP orig_ZipFiles = NULL, orig_unZipFile = NULL, orig_unZipFilePassword = NULL;

// Recursively add files to a zip archive using minizip C API
static void addFileToZip(zipFile64 zf, NSString *basePath, NSString *relativePath) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *fullPath = [basePath stringByAppendingPathComponent:relativePath];
    BOOL isDir = NO;
    [fm fileExistsAtPath:fullPath isDirectory:&isDir];
    if (isDir) {
        // Add directory entry
        NSString *dirEntry = [relativePath stringByAppendingString:@"/"];
        p_zipOpenNewFileInZip64(zf, dirEntry.UTF8String, NULL, NULL, 0, NULL, 0, NULL, 0, 0, 0);
        p_zipCloseFileInZip(zf);
        for (NSString *item in [fm contentsOfDirectoryAtPath:fullPath error:nil])
            addFileToZip(zf, basePath, [relativePath stringByAppendingPathComponent:item]);
    } else {
        NSData *data = [NSData dataWithContentsOfFile:fullPath];
        if (!data) return;
        // Z_DEFLATED=8, Z_DEFAULT_COMPRESSION=-1
        p_zipOpenNewFileInZip64(zf, relativePath.UTF8String, NULL, NULL, 0, NULL, 0, NULL, 8, -1, data.length > 0xFFFFFFFF);
        p_zipWriteInFileInZip(zf, data.bytes, (unsigned int)data.length);
        p_zipCloseFileInZip(zf);
    }
}

// Hook: -[Zipper ZipFiles:toFilePath:currentDirectory:]
static id hook_ZipFiles(id self, SEL _cmd, id files, id toFilePath, id currentDirectory) {
    @try {
        loadMinizip();
        if (!g_minizipLoaded) return orig_ZipFiles ? ((id(*)(id,SEL,id,id,id))orig_ZipFiles)(self, _cmd, files, toFilePath, currentDirectory) : nil;
        zipFile64 zf = p_zipOpen64(((NSString *)toFilePath).UTF8String, 0); // APPEND_STATUS_CREATE=0
        if (!zf) { NSLog(@"[Tweak] zipOpen64 failed"); return nil; }

        for (id fi in files) {
            NSString *fn = [fi performSelector:NSSelectorFromString(@"fileName")];
            if (fn) addFileToZip(zf, currentDirectory, fn);
        }
        p_zipClose(zf, NULL);

        // Return FileItem if zip was created (matching original behavior)
        if ([[NSFileManager defaultManager] fileExistsAtPath:toFilePath]) {
            Class FI = NSClassFromString(@"FileItem");
            if (FI) {
                id item = [[FI alloc] init];
                ((void(*)(id,SEL,id,id))objc_msgSend)(item, NSSelectorFromString(@"setFilePath:attribute:"), toFilePath, nil);
                return item;
            }
        }
        return nil;
    } @catch (NSException *e) { NSLog(@"[Tweak] Zip error: %@", e); return nil; }
}

// Hook: -[Zipper unZipFile:toPath:currentDirectory:outMessage:]
static id hook_unZipFile(id self, SEL _cmd, id zipPath, id toPath, id currentDir, id *outMsg) {
    @try {
        loadMinizip();
        if (!g_minizipLoaded) return orig_unZipFile ? ((id(*)(id,SEL,id,id,id,id*))orig_unZipFile)(self, _cmd, zipPath, toPath, currentDir, outMsg) : nil;
        // zipPath is a FileItem, get the actual path string
        NSString *zipPathStr = zipPath;
        if ([zipPath respondsToSelector:NSSelectorFromString(@"filePath")])
            zipPathStr = [zipPath performSelector:NSSelectorFromString(@"filePath")];

        unzFile64 uf = p_unzOpen64(((NSString *)zipPathStr).UTF8String);
        if (!uf) { if (outMsg) *outMsg = @"Failed to open zip"; return nil; }

        NSFileManager *fm = [NSFileManager defaultManager];
        NSString *destPath = toPath;
        [fm createDirectoryAtPath:destPath withIntermediateDirectories:YES attributes:nil error:nil];

        char filename[512];
        uint8_t buf[32768];
        int ret = p_unzGoToFirstFile(uf);
        while (ret == 0) {
            p_unzGetCurrentFileInfo64(uf, NULL, filename, sizeof(filename), NULL, 0, NULL, 0);
            NSString *name = [NSString stringWithUTF8String:filename];
            NSString *fullPath = [destPath stringByAppendingPathComponent:name];

            if ([name hasSuffix:@"/"]) {
                [fm createDirectoryAtPath:fullPath withIntermediateDirectories:YES attributes:nil error:nil];
            } else {
                [fm createDirectoryAtPath:[fullPath stringByDeletingLastPathComponent]
                  withIntermediateDirectories:YES attributes:nil error:nil];

                if (p_unzOpenCurrentFilePassword(uf, NULL) == 0) {
                    NSMutableData *fileData = [NSMutableData data];
                    int bytesRead;
                    while ((bytesRead = p_unzReadCurrentFile(uf, buf, sizeof(buf))) > 0)
                        [fileData appendBytes:buf length:bytesRead];
                    p_unzCloseCurrentFile(uf);
                    [fileData writeToFile:fullPath atomically:YES];
                }
            }
            ret = p_unzGoToNextFile(uf);
        }
        p_unzClose(uf);

        if (outMsg) *outMsg = @"OK";

        // Return array of extracted FileItems (matching original behavior)
        NSArray *contents = [fm contentsOfDirectoryAtPath:destPath error:nil];
        if (contents.count > 0) {
            Class FI = NSClassFromString(@"FileItem");
            if (FI) {
                id item = [[FI alloc] init];
                ((void(*)(id,SEL,id,id))objc_msgSend)(item, NSSelectorFromString(@"setFilePath:attribute:"), destPath, nil);
                return @[item];
            }
        }
        return nil;
    } @catch (NSException *e) { NSLog(@"[Tweak] Unzip error: %@", e); if (outMsg) *outMsg = [e reason]; return nil; }
}

// Hook: -[Zipper unZipFile:toPath:currentDirectory:withPassword:outMessage:]
static id hook_unZipFilePassword(id self, SEL _cmd, id zipPath, id toPath, id currentDir, id password, id *outMsg) {
    return hook_unZipFile(self, @selector(unZipFile:toPath:currentDirectory:outMessage:), zipPath, toPath, currentDir, outMsg);
}

#pragma mark - Apps Manager Fix

// Full Apps Manager fix for sandbox-escaped devices.
// LSApplicationProxy properties (localizedName, iconsDictionary, dataContainerURL,
// staticDiskUsage, etc.) return nil without entitlements.
// Fix: Hook setAppProxy: to populate from Info.plist + filesystem directly.
// Hook calculateDiskUsage to walk bundle dirs. Hook tap to use bundle path fallback.

@interface LSApplicationProxy : NSObject
+ (id)applicationProxyForIdentifier:(NSString *)bundleId;
- (NSString *)applicationIdentifier;
- (NSURL *)bundleURL;
- (NSURL *)dataContainerURL;
- (NSString *)localizedName;
- (NSString *)bundleVersion;
- (NSString *)shortVersionString;
- (NSString *)applicationType;
- (NSDictionary *)iconsDictionary;
- (NSNumber *)staticDiskUsage;
- (NSNumber *)dynamicDiskUsage;
@end

@interface LSApplicationWorkspace : NSObject
+ (id)defaultWorkspace;
- (NSArray *)allApplications;
@end

// --- Helper: find app bundle path from bundleId ---
static NSString *findBundlePath(NSString *bundleId) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *appsDir = @"/var/containers/Bundle/Application";
    for (NSString *uuid in [fm contentsOfDirectoryAtPath:appsDir error:nil]) {
        NSString *uuidPath = [appsDir stringByAppendingPathComponent:uuid];
        for (NSString *item in [fm contentsOfDirectoryAtPath:uuidPath error:nil]) {
            if (![item hasSuffix:@".app"]) continue;
            NSString *appPath = [uuidPath stringByAppendingPathComponent:item];
            NSString *plist = [appPath stringByAppendingPathComponent:@"Info.plist"];
            NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:plist];
            if ([info[@"CFBundleIdentifier"] isEqualToString:bundleId]) return appPath;
        }
    }
    // System apps
    for (NSString *item in [fm contentsOfDirectoryAtPath:@"/Applications" error:nil]) {
        if (![item hasSuffix:@".app"]) continue;
        NSString *appPath = [@"/Applications" stringByAppendingPathComponent:item];
        NSString *plist = [appPath stringByAppendingPathComponent:@"Info.plist"];
        NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:plist];
        if ([info[@"CFBundleIdentifier"] isEqualToString:bundleId]) return appPath;
    }
    return nil;
}

// --- Helper: find data container path ---
static NSString *findDataContainer(NSString *bundleId) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *dataDir = @"/var/mobile/Containers/Data/Application";
    for (NSString *uuid in [fm contentsOfDirectoryAtPath:dataDir error:nil]) {
        NSString *uuidPath = [dataDir stringByAppendingPathComponent:uuid];
        NSString *metaPlist = [uuidPath stringByAppendingPathComponent:@".com.apple.mobile_container_manager.metadata.plist"];
        NSDictionary *meta = [NSDictionary dictionaryWithContentsOfFile:metaPlist];
        if ([meta[@"MCMMetadataIdentifier"] isEqualToString:bundleId]) return uuidPath;
    }
    return nil;
}

// --- Helper: find best icon in bundle ---
static NSString *findIconPath(NSString *bundlePath, NSDictionary *infoPlist) {
    NSFileManager *fm = [NSFileManager defaultManager];
    // Try CFBundleIcons -> CFBundlePrimaryIcon -> CFBundleIconFiles
    NSDictionary *icons = infoPlist[@"CFBundleIcons"];
    NSDictionary *primary = icons[@"CFBundlePrimaryIcon"];
    NSArray *iconFiles = primary[@"CFBundleIconFiles"];
    if (!iconFiles) iconFiles = infoPlist[@"CFBundleIconFiles"];

    NSString *bestIcon = nil;
    unsigned long long bestSize = 0;
    if (iconFiles.count > 0) {
        for (NSString *iconName in iconFiles) {
            // Try exact name and @2x/@3x variants
            NSArray *variants = @[
                iconName,
                [iconName stringByAppendingString:@"@2x.png"],
                [iconName stringByAppendingString:@"@3x.png"],
                [iconName stringByAppendingString:@"@2x~iphone.png"],
                [iconName stringByAppendingString:@"@3x~iphone.png"],
                [NSString stringWithFormat:@"%@.png", iconName],
            ];
            for (NSString *v in variants) {
                NSString *full = [bundlePath stringByAppendingPathComponent:v];
                NSDictionary *attrs = [fm attributesOfItemAtPath:full error:nil];
                unsigned long long sz = [attrs fileSize];
                if (sz > bestSize) { bestSize = sz; bestIcon = full; }
            }
        }
    }

    // Fallback: scan for Icon*.png / AppIcon*.png
    if (!bestIcon) {
        for (NSString *file in [fm contentsOfDirectoryAtPath:bundlePath error:nil]) {
            if (([file hasPrefix:@"Icon"] || [file hasPrefix:@"icon"] || [file hasPrefix:@"AppIcon"])
                && [file hasSuffix:@".png"]) {
                NSString *full = [bundlePath stringByAppendingPathComponent:file];
                NSDictionary *attrs = [fm attributesOfItemAtPath:full error:nil];
                unsigned long long sz = [attrs fileSize];
                if (sz > bestSize) { bestSize = sz; bestIcon = full; }
            }
        }
    }
    return bestIcon;
}

// --- Hook: allApplications fallback ---
static IMP orig_allApplications = NULL;
static id hook_allApplications(id self, SEL _cmd) {
    NSArray *origResult = ((id(*)(id,SEL))orig_allApplications)(self, _cmd);
    if (origResult && origResult.count > 0) return origResult;

    NSMutableArray *apps = [NSMutableArray array];
    NSFileManager *fm = [NSFileManager defaultManager];
    void (^scanDir)(NSString *) = ^(NSString *dir) {
        for (NSString *uuid in [fm contentsOfDirectoryAtPath:dir error:nil]) {
            NSString *uuidPath = [dir stringByAppendingPathComponent:uuid];
            for (NSString *item in [fm contentsOfDirectoryAtPath:uuidPath error:nil]) {
                if (![item hasSuffix:@".app"]) continue;
                NSString *plist = [[uuidPath stringByAppendingPathComponent:item] stringByAppendingPathComponent:@"Info.plist"];
                NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:plist];
                NSString *bid = info[@"CFBundleIdentifier"];
                if (bid) {
                    id proxy = [NSClassFromString(@"LSApplicationProxy") applicationProxyForIdentifier:bid];
                    if (proxy) [apps addObject:proxy];
                }
            }
        }
    };
    scanDir(@"/var/containers/Bundle/Application");
    // System apps (flat structure)
    for (NSString *item in [fm contentsOfDirectoryAtPath:@"/Applications" error:nil]) {
        if (![item hasSuffix:@".app"]) continue;
        NSString *plist = [[@"/Applications" stringByAppendingPathComponent:item] stringByAppendingPathComponent:@"Info.plist"];
        NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:plist];
        NSString *bid = info[@"CFBundleIdentifier"];
        if (bid) {
            id proxy = [NSClassFromString(@"LSApplicationProxy") applicationProxyForIdentifier:bid];
            if (proxy) [apps addObject:proxy];
        }
    }
    NSLog(@"[Tweak] Apps Manager: found %lu apps via filesystem", (unsigned long)apps.count);
    return apps;
}

// --- Hook: setAppProxy: — populate name, icon, paths from filesystem ---
static IMP orig_setAppProxy = NULL;
static void hook_setAppProxy(id self, SEL _cmd, id proxy) {
    // Call original first
    ((void(*)(id,SEL,id))orig_setAppProxy)(self, _cmd, proxy);

    NSString *bundleId = [self performSelector:NSSelectorFromString(@"bundleId")];
    if (!bundleId) return;

    NSString *bundlePath = nil;
    NSString *currentFilePath = [self performSelector:NSSelectorFromString(@"filePath")];

    // Fix filePath if missing or inaccessible
    if (!currentFilePath || currentFilePath.length == 0) {
        NSURL *bundleURL = [proxy bundleURL];
        if (bundleURL) bundlePath = [bundleURL path];
        if (!bundlePath) bundlePath = findBundlePath(bundleId);
        if (bundlePath) {
            ((void(*)(id,SEL,id))objc_msgSend)(self, NSSelectorFromString(@"setFilePath:"), bundlePath);
        }
    } else {
        bundlePath = currentFilePath;
    }

    // Fix display name — always prefer Info.plist name over proxy
    if (bundlePath) {
        NSString *plist = [bundlePath stringByAppendingPathComponent:@"Info.plist"];
        NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:plist];
        NSString *name = info[@"CFBundleDisplayName"];
        if (!name) name = info[@"CFBundleName"];
        if (!name) name = [proxy localizedName];
        if (!name) name = bundleId;
        ((void(*)(id,SEL,id))objc_msgSend)(self, NSSelectorFromString(@"setAFileName:"), name);
    }

    // Fix icon path
    NSString *iconPath = ((id(*)(id,SEL))objc_msgSend)(self, NSSelectorFromString(@"iconPath"));
    if (!iconPath && bundlePath) {
        NSString *plist = [bundlePath stringByAppendingPathComponent:@"Info.plist"];
        NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:plist];
        NSString *found = findIconPath(bundlePath, info);
        if (found) {
            ((void(*)(id,SEL,id))objc_msgSend)(self, NSSelectorFromString(@"setIconPath:"), found);
        }
    }

    // Fix document path
    NSString *docPath = ((id(*)(id,SEL))objc_msgSend)(self, NSSelectorFromString(@"documentPath"));
    if (!docPath) {
        NSURL *dataURL = [proxy dataContainerURL];
        if (dataURL) docPath = [dataURL path];
        if (!docPath) docPath = findDataContainer(bundleId);
        if (docPath) {
            ((void(*)(id,SEL,id))objc_msgSend)(self, NSSelectorFromString(@"setDocumentPath:"), docPath);
        }
    }

    // Fix version
    NSString *ver = ((id(*)(id,SEL))objc_msgSend)(self, NSSelectorFromString(@"version"));
    if (!ver || ver.length == 0) {
        ver = [proxy bundleVersion];
        if (!ver && bundlePath) {
            NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:
                [bundlePath stringByAppendingPathComponent:@"Info.plist"]];
            ver = info[@"CFBundleShortVersionString"];
            if (!ver) ver = info[@"CFBundleVersion"];
        }
        if (ver) ((void(*)(id,SEL,id))objc_msgSend)(self, NSSelectorFromString(@"setVersion:"), ver);
    }
}


// --- Hook: browserView:didSelectItemAtIndexPath: — fallback to bundle path ---
static IMP orig_didSelectItem = NULL;
static void hook_didSelectItem(id self, SEL _cmd, id browserView, id indexPath) {
    // Get the selected item
    id fileList = ((id(*)(id,SEL))objc_msgSend)(self, NSSelectorFromString(@"fileList"));
    NSUInteger row = ((NSUInteger(*)(id,SEL))objc_msgSend)(indexPath, @selector(row));
    id item = ((id(*)(id,SEL,NSUInteger))objc_msgSend)(fileList, NSSelectorFromString(@"objectAtIndex:"), row);

    NSString *docPath = ((id(*)(id,SEL))objc_msgSend)(item, NSSelectorFromString(@"documentPath"));
    NSString *bundlePath = [item performSelector:NSSelectorFromString(@"filePath")];

    // If documentPath is nil but bundlePath exists, set documentPath to bundlePath
    // so the original handler can navigate there instead of showing error
    if (!docPath && bundlePath) {
        ((void(*)(id,SEL,id))objc_msgSend)(item, NSSelectorFromString(@"setDocumentPath:"), bundlePath);
    }

    // Call original
    ((void(*)(id,SEL,id,id))orig_didSelectItem)(self, _cmd, browserView, indexPath);
}

#pragma mark - License / Integrity Bypass

// Suppress "Main binary was modified" and "Not activated" alerts.
// +[TGAlertController showAlertWithTitle:text:cancelButton:otherButtons:completion:]
// checks the text parameter; if it's the "binary was modified" integrity alert, swallow it.
static IMP orig_showAlert = NULL;
static id hook_showAlertWithTitle(id self, SEL _cmd, id title, id text, id cancelButton, id otherButtons, id completion) {
    NSString *textStr = text;
    if ([textStr isKindOfClass:[NSString class]]) {
        if ([textStr containsString:@"binary was modified"] ||
            [textStr containsString:@"reinstall Filza"]) {
            NSLog(@"[Tweak] Suppressed integrity alert");
            return nil;
        }
    }
    // Pass through all other alerts
    return ((id(*)(id,SEL,id,id,id,id,id))orig_showAlert)(self, _cmd, title, text, cancelButton, otherButtons, completion);
}

#pragma mark - Tweak state files

// <container>/Library/FilzaJailed: small plists owned by the tweak. They are
// inside the container, so they are readable before the sandbox is opened.
static NSString *tweakStatePath(NSString *name) {
    NSString *library = [NSSearchPathForDirectoriesInDomains(
        NSLibraryDirectory, NSUserDomainMask, YES) firstObject];
    NSString *directory = [library stringByAppendingPathComponent:@"FilzaJailed"];
    [[NSFileManager defaultManager] createDirectoryAtPath:directory
                              withIntermediateDirectories:YES
                                               attributes:nil error:nil];
    return [directory stringByAppendingPathComponent:name];
}

#pragma mark - Activation (device serial for Filza's own licensing)

// Filza activates per device: it asks its root helper for the serial number
// and UDID ("device-info"), sends them to tigisoftware.com and stores the
// signed answer. Without the helper the serial is "UNKNOWN", so a purchased
// license can never be activated. Nothing about the license check is
// changed here; the tweak only answers "device-info" with the real values.
//
// Sources, readable once the sandbox is open:
//   serial  /var/mobile/Library/Logs/AppleSupport/general.log  ("serial":"…")
//   UDID    com.apple.appstored ArcadeDeviceGUID (same string as the UDID)
// The last values found are kept in device.plist so that launches which
// start before the sandbox is open still report the right serial.

static NSString *readDeviceSerial(void) {
    NSString *log = [NSString stringWithContentsOfFile:
        @"/var/mobile/Library/Logs/AppleSupport/general.log"
        encoding:NSUTF8StringEncoding error:nil];
    if (!log) return nil;
    NSRegularExpression *pattern = [NSRegularExpression
        regularExpressionWithPattern:@"\"serial\"\\s*:\\s*\"([A-Z0-9]{8,16})\""
                             options:0 error:nil];
    // The serial record is not guaranteed to be in the first 1 KiB.
    // Search the complete log and use the most recent valid record.
    NSArray<NSTextCheckingResult *> *matches = [pattern matchesInString:log
        options:0 range:NSMakeRange(0, log.length)];
    NSTextCheckingResult *match = matches.lastObject;
    return match ? [log substringWithRange:[match rangeAtIndex:1]] : nil;
}

static NSString *readDeviceUDID(void) {
    NSDictionary *store = [NSDictionary dictionaryWithContentsOfFile:
        @"/var/mobile/Library/Preferences/com.apple.appstored.plist"];
    NSString *value = store[@"ArcadeDeviceGUID"];
    if (![value isKindOfClass:[NSString class]]) return nil;
    NSRegularExpression *pattern = [NSRegularExpression
        regularExpressionWithPattern:@"^([0-9A-Fa-f]{8}-[0-9A-Fa-f]{16}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})$"
                             options:NSRegularExpressionCaseInsensitive error:nil];
    return [pattern numberOfMatchesInString:value options:0
        range:NSMakeRange(0, value.length)] ? value : nil;
}

static NSDictionary *deviceInfoForActivation(void) {
    NSString *cachePath = tweakStatePath(@"device.plist");
    NSMutableDictionary *info = [NSMutableDictionary
        dictionaryWithDictionary:[NSDictionary dictionaryWithContentsOfFile:cachePath] ?: @{}];
    NSString *serial = readDeviceSerial();
    NSString *udid = readDeviceUDID();
    BOOL changed = NO;
    if (serial && ![info[@"__s"] isEqual:serial]) { info[@"__s"] = serial; changed = YES; }
    if (udid && ![info[@"__u"] isEqual:udid]) { info[@"__u"] = udid; changed = YES; }
    if (changed) [info writeToFile:cachePath atomically:YES];
    // Log only presence/freshness, never the serial or UDID themselves.
    NSLog(@"[Tweak][Activation] serial_fresh=%d udid_fresh=%d "
          "serial_available=%d udid_available=%d cache_path_readable=%d",
          serial.length > 0, udid.length > 0,
          [info[@"__s"] isKindOfClass:[NSString class]] && [info[@"__s"] length] > 0,
          [info[@"__u"] isKindOfClass:[NSString class]] && [info[@"__u"] length] > 0,
          [[NSFileManager defaultManager] isReadableFileAtPath:cachePath]);
    return info.count ? info : nil;
}

// -[TGRootFileManager getDeviceInfo] -> @{@"__s": serial, @"__u": udid}
static id hook_getDeviceInfo(id self, SEL _cmd) {
    NSDictionary *info = deviceInfoForActivation();
    NSLog(@"[Tweak][Activation] TGRootFileManager getDeviceInfo called; result=%d",
          info.count > 0);
    return info;
}

#pragma mark - Look choice (new / classic) kept in a file

// Filza 5 asks "new look or classic look" when it finds no LookChosen flag.
// The choice is mirrored into look.plist; when the flag is missing but the
// file exists, the saved look is applied again instead of asking.

static IMP orig_applyLook = NULL;
static void hook_applyLook(id self, SEL _cmd, BOOL newLook) {
    ((void(*)(id,SEL,BOOL))orig_applyLook)(self, _cmd, newLook);
    [@{@"newLook": @(newLook)} writeToFile:tweakStatePath(@"look.plist") atomically:YES];
    NSLog(@"[Tweak] look saved: %@", newLook ? @"new" : @"classic");
}

static IMP orig_shouldAskForLook = NULL;
static BOOL hook_shouldAskForLook(id self, SEL _cmd) {
    NSDictionary *saved = [NSDictionary dictionaryWithContentsOfFile:tweakStatePath(@"look.plist")];
    NSNumber *newLook = saved[@"newLook"];
    if (![newLook isKindOfClass:[NSNumber class]]) {
        // Nothing saved yet: let Filza decide (it may ask once).
        return ((BOOL(*)(id,SEL))orig_shouldAskForLook)(self, _cmd);
    }
    id defaults = ((id(*)(id,SEL))objc_msgSend)(NSClassFromString(@"TGUserDefaults"),
        NSSelectorFromString(@"standardUserDefaults"));
    id chosen = ((id(*)(id,SEL,id))objc_msgSend)(defaults,
        NSSelectorFromString(@"objectForKey:"), @"LookChosen");
    if (!chosen) {
        // The flag was lost: restore the look the way Filza's own handler does.
        Class preferences = NSClassFromString(@"TGPreferences");
        ((void(*)(id,SEL,BOOL))objc_msgSend)(preferences,
            NSSelectorFromString(@"applyLook:"), newLook.boolValue);
        ((void(*)(id,SEL,id,id))objc_msgSend)(defaults,
            NSSelectorFromString(@"setObject:forKey:"), @YES, @"LookChosen");
        ((BOOL(*)(id,SEL))objc_msgSend)(defaults, NSSelectorFromString(@"synchronize"));
        id themes = ((id(*)(id,SEL))objc_msgSend)(NSClassFromString(@"ThemeManager"),
            NSSelectorFromString(@"sharedInstance"));
        if ([themes respondsToSelector:NSSelectorFromString(@"reloadIconTheme")]) {
            ((void(*)(id,SEL))objc_msgSend)(themes, NSSelectorFromString(@"reloadIconTheme"));
        }
        NSLog(@"[Tweak] look restored from file: %@", newLook.boolValue ? @"new" : @"classic");
    }
    return NO;
}

#pragma mark - Auto-chown app bundles on navigate

// Lazy, per-.app chown: when Filza lists any path inside
// /var/containers/Bundle/Application/<UUID>/<Name>.app[/...], run
// apfs_own_tree on that .app (one time) to flip everything to 501:501.

static NSMutableSet<NSString *> *g_chowned_apps = nil;
static dispatch_queue_t g_chown_queue = NULL;

// Returns the .app root path for any path inside a Bundle/Application/<UUID>/<Name>.app,
// or nil if the path isn't inside one.
static NSString *app_root_for_path(NSString *path) {
    if (![path hasPrefix:@"/var/containers/Bundle/Application/"]) return nil;
    NSArray<NSString *> *comps = [path pathComponents];
    for (NSUInteger i = 0; i < comps.count; i++) {
        if ([comps[i] hasSuffix:@".app"]) {
            return [NSString pathWithComponents:
                [comps subarrayWithRange:NSMakeRange(0, i + 1)]];
        }
    }
    return nil;
}

// apfs_own writes through the Darksword kernel primitive. On the Terminus
// path (iOS 27.0 - 27.2.1) that primitive is never set up.
static BOOL g_legacy_krw_ready = NO;

static void ensure_app_chowned_async(NSString *path) {
    if (!g_legacy_krw_ready) return;
    NSString *appRoot = app_root_for_path(path);
    if (!appRoot) return;

    @synchronized(g_chowned_apps) {
        if ([g_chowned_apps containsObject:appRoot]) return;
        [g_chowned_apps addObject:appRoot];
    }

    dispatch_async(g_chown_queue, ^{
        NSLog(@"[Tweak] auto-chown: %@", appRoot);
        apfs_own_tree([appRoot UTF8String], 501, 501);
    });
}

static IMP orig_contentsOfDirectory = NULL;
static id hook_contentsOfDirectory(id self, SEL _cmd, id path, NSError **error) {
    if ([path isKindOfClass:[NSString class]]) {
        ensure_app_chowned_async((NSString *)path);
    }
    return ((id(*)(id,SEL,id,NSError**))orig_contentsOfDirectory)(self, _cmd, path, error);
}

#pragma mark - Ownership on demand (iOS 27.0 - 27.2.1)

// The sandbox escape opens the sandbox only; files of root or _installd are
// still protected by Unix permissions, and the process credential cannot be
// changed (it lives in read-only kernel memory). Instead, right before Filza
// creates, replaces, moves, deletes or re-attributes something it may not
// modify, the items in the way are handed to the current user in the APFS
// inode. Nothing happens for paths that are already writable.

enum {
    OwnItem = 1 << 0,    // the path itself, if it exists
    OwnParent = 1 << 1,  // its nearest existing ancestor directory
    OwnTree = 1 << 2,    // the path and every directory below it
    OwnAlways = 1 << 3,  // attribute changes need ownership, not write access
};

typedef struct {
    const char *selector;
    int roles[2];        // for the first and second path argument
    int pathIndex[2];    // argument positions (0-based, after self/_cmd), -1 = none
    int flagsIndex;      // open(2) flags argument, -1 = none
} OwnSpec;

static const OwnSpec kOwnSpecs[] = {
    {"createDirectoryAtPath:withIntermediateDirectories:attributes:error:", {OwnParent}, {0, -1}, -1},
    {"createDirectoryAtURL:withIntermediateDirectories:attributes:error:", {OwnParent}, {0, -1}, -1},
    {"createFileAtPath:contents:attributes:", {OwnParent | OwnItem}, {0, -1}, -1},
    {"createSymbolicLinkAtPath:withDestinationPath:error:", {OwnParent}, {0, -1}, -1},
    {"createSymbolicLinkAtURL:withDestinationURL:error:", {OwnParent}, {0, -1}, -1},
    {"createHardLinkAtPath:withDestinationPath:error:", {OwnParent}, {0, -1}, -1},
    {"moveItemAtPath:toPath:error:", {OwnParent | OwnItem, OwnParent | OwnItem}, {0, 1}, -1},
    {"moveItemAtURL:toURL:error:", {OwnParent | OwnItem, OwnParent | OwnItem}, {0, 1}, -1},
    {"moveItemAtPathEx:toPath:error:", {OwnParent | OwnItem, OwnParent | OwnItem}, {0, 1}, -1},
    {"moveItemAtURLEx:toURL:error:", {OwnParent | OwnItem, OwnParent | OwnItem}, {0, 1}, -1},
    {"asyncMoveItemAtURL:toURL:completion:", {OwnParent | OwnItem, OwnParent | OwnItem}, {0, 1}, -1},
    {"asyncMoveItemAtURLEx:toURL:completion:", {OwnParent | OwnItem, OwnParent | OwnItem}, {0, 1}, -1},
    {"renameExclusiveAtPath:toPath:", {OwnParent | OwnItem, OwnParent}, {0, 1}, -1},
    {"copyItemAtPath:toPath:error:", {OwnParent | OwnTree}, {1, -1}, -1},
    {"copyItemAtURL:toURL:error:", {OwnParent | OwnTree}, {1, -1}, -1},
    {"copyItemAtPathEx:toPath:error:", {OwnParent | OwnTree}, {1, -1}, -1},
    {"copyItemAtURLEx:toURL:error:", {OwnParent | OwnTree}, {1, -1}, -1},
    {"asyncCopyItemAtURL:toURL:completion:", {OwnParent | OwnTree}, {1, -1}, -1},
    {"asyncCopyItemAtURLEx:toURL:completion:", {OwnParent | OwnTree}, {1, -1}, -1},
    {"copyReplacingItemAtPath:toPath:exists:error:", {OwnParent | OwnItem}, {1, -1}, -1},
    {"mergeFolderAtURL:intoURL:error:option:", {OwnParent | OwnTree}, {1, -1}, -1},
    {"removeItemAtPath:error:", {OwnParent | OwnTree}, {0, -1}, -1},
    {"removeItemAtURL:error:", {OwnParent | OwnTree}, {0, -1}, -1},
    {"removeItemAtPathEx:error:", {OwnParent | OwnTree}, {0, -1}, -1},
    {"removeItemAtURLEx:error:", {OwnParent | OwnTree}, {0, -1}, -1},
    {"unlink:", {OwnParent}, {0, -1}, -1},
    {"rmdir:", {OwnParent}, {0, -1}, -1},
    {"mkdir:mode:", {OwnParent}, {0, -1}, -1},
    {"setAttributes:ofItemAtPath:error:", {OwnItem | OwnAlways}, {1, -1}, -1},
    {"setAttributesEx:ofItemAtPath:error:", {OwnItem | OwnAlways}, {1, -1}, -1},
    {"setChown:addChmod:path:error:", {OwnItem | OwnAlways}, {2, -1}, -1},
    {"setExtendedAttributes:ofItemAtPath:error:", {OwnItem}, {1, -1}, -1},
    {"setxattr:name:value:position:option:", {OwnItem}, {0, -1}, -1},
    {"setTagValue:forItemAtPath:", {OwnItem}, {1, -1}, -1},
    {"replaceFileAtPath:withData:", {OwnParent | OwnItem}, {0, -1}, -1},
    {"openFile:withFlags:", {OwnParent | OwnItem}, {0, -1}, 1},
    {"fileDescriptorForFileAtPath:withFlags:andModes:", {OwnParent | OwnItem}, {0, -1}, 1},
    {"writeToFilePrivileged:atomically:", {OwnParent | OwnItem}, {0, -1}, -1},
};

static NSMapTable *g_own_originals;   // Method -> NSValue(IMP)
static NSMapTable *g_own_specs;       // Method -> NSValue(const OwnSpec *)
static NSMutableSet<NSString *> *g_own_refused;
static const NSUInteger kOwnBatchLimit = 96;

static BOOL own_needed(NSString *path, BOOL always) {
    struct stat st;
    const char *fs = path.fileSystemRepresentation;
    if (lstat(fs, &st) != 0 || S_ISLNK(st.st_mode)) return NO;
    if (st.st_uid == getuid()) return NO;
    if (!always && access(fs, S_ISDIR(st.st_mode) ? (W_OK | X_OK) : W_OK) == 0) {
        return NO;
    }
    struct statfs volume;
    if (statfs(fs, &volume) != 0 || (volume.f_flags & MNT_RDONLY)) return NO;
    // Changing these breaks code-signature or FairPlay validation of the app.
    for (NSString *part in path.pathComponents) {
        if ([part isEqualToString:@"_CodeSignature"] ||
            [part isEqualToString:@"SC_Info"]) return NO;
    }
    @synchronized (g_own_refused) {
        if ([g_own_refused containsObject:path]) return NO;
    }
    return YES;
}

static void own_collect(NSMutableOrderedSet<NSString *> *out, NSString *path,
                        int roles) {
    if (!path.length || !path.isAbsolutePath) return;
    path = path.stringByStandardizingPath;
    NSString *home = NSHomeDirectory();
    if (home.length && [path hasPrefix:home]) return;
    const BOOL always = (roles & OwnAlways) != 0;
    if (roles & OwnParent) {
        NSString *parent = path.stringByDeletingLastPathComponent;
        struct stat st;
        while (parent.length > 1 &&
               lstat(parent.fileSystemRepresentation, &st) != 0) {
            parent = parent.stringByDeletingLastPathComponent;
        }
        if (own_needed(parent, NO)) [out addObject:parent];
    }
    if (roles & (OwnItem | OwnTree)) {
        if (own_needed(path, always)) [out addObject:path];
    }
    if (roles & OwnTree) {
        struct stat st;
        if (lstat(path.fileSystemRepresentation, &st) == 0 &&
            S_ISDIR(st.st_mode)) {
            NSDirectoryEnumerator *walker =
                [NSFileManager.defaultManager enumeratorAtPath:path];
            for (NSString *relative in walker) {
                if (out.count >= kOwnBatchLimit) break;
                NSString *child = [path stringByAppendingPathComponent:relative];
                if (lstat(child.fileSystemRepresentation, &st) == 0 &&
                    S_ISDIR(st.st_mode) && own_needed(child, NO)) {
                    [out addObject:child];
                }
            }
        }
    }
}

static void own_prepare(NSOrderedSet<NSString *> *paths) {
    if (!paths.count) return;
    NSArray<NSString *> *list = paths.array;
    if (list.count > kOwnBatchLimit) {
        list = [list subarrayWithRange:NSMakeRange(0, kOwnBatchLimit)];
    }
    NSLog(@"[Tweak] taking ownership of %lu item(s): %@",
          (unsigned long)list.count, list.firstObject);
    int changed = terminus_take_ownership(list);
    NSLog(@"[Tweak] ownership changed for %d item(s)", changed);
    // Whatever is still not ours is not tried again in this launch.
    @synchronized (g_own_refused) {
        for (NSString *path in list) {
            struct stat st;
            if (lstat(path.fileSystemRepresentation, &st) == 0 &&
                st.st_uid != getuid()) [g_own_refused addObject:path];
        }
    }
}

static NSString *own_path_argument(Method method, int index, void *raw) {
    if (!raw) return nil;
    char *type = method_copyArgumentType(method, 2 + (unsigned)index);
    NSString *path = nil;
    if (type && type[0] == '@') {
        id object = (__bridge id)raw;
        if ([object isKindOfClass:NSURL.class]) {
            path = [(NSURL *)object isFileURL] ? [(NSURL *)object path] : nil;
        } else if ([object isKindOfClass:NSString.class]) {
            path = object;
        }
    } else if (type && (type[0] == '*' || (type[0] == 'r' && type[1] == '*'))) {
        path = [NSFileManager.defaultManager
            stringWithFileSystemRepresentation:raw length:strlen(raw)];
    }
    free(type);
    return path;
}

// Every hooked method takes at most five register-sized, non-floating
// arguments, so one forwarder fits all of them.
static void *hook_own_forward(id self, SEL _cmd, void *a0, void *a1, void *a2,
                              void *a3, void *a4) {
    Method method = class_getInstanceMethod(object_getClass(self), _cmd);
    IMP original = [[g_own_originals objectForKey:(__bridge id)(void *)method]
        pointerValue];
    const OwnSpec *spec = [[g_own_specs objectForKey:(__bridge id)(void *)method]
        pointerValue];
    void *arguments[5] = {a0, a1, a2, a3, a4};
    if (spec && original) {
        @autoreleasepool {
            BOOL writes = YES;
            if (spec->flagsIndex >= 0) {
                int flags = (int)(intptr_t)arguments[spec->flagsIndex];
                writes = (flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC |
                                   O_APPEND)) != 0;
            }
            if (writes) {
                NSMutableOrderedSet<NSString *> *needed =
                    [NSMutableOrderedSet orderedSet];
                for (int i = 0; i < 2; ++i) {
                    if (spec->pathIndex[i] < 0) continue;
                    own_collect(needed, own_path_argument(method,
                        spec->pathIndex[i], arguments[spec->pathIndex[i]]),
                        spec->roles[i]);
                }
                own_prepare(needed);
            }
        }
    }
    if (!original) return NULL;
    return ((void *(*)(id, SEL, void *, void *, void *, void *, void *))
        original)(self, _cmd, a0, a1, a2, a3, a4);
}

static void install_own_hook(Class cls, const OwnSpec *spec) {
    Method method = class_getInstanceMethod(cls, sel_registerName(spec->selector));
    if (!method || method_getNumberOfArguments(method) > 7) return;
    if ([g_own_originals objectForKey:(__bridge id)(void *)method]) return;
    [g_own_originals setObject:[NSValue valueWithPointer:
        method_getImplementation(method)] forKey:(__bridge id)(void *)method];
    [g_own_specs setObject:[NSValue valueWithPointer:spec]
                    forKey:(__bridge id)(void *)method];
    method_setImplementation(method, (IMP)hook_own_forward);
}

static void installOwnershipHooks(void) {
    if (!terminus_os_supported()) return;
    NSPointerFunctionsOptions keys = NSPointerFunctionsOpaqueMemory |
        NSPointerFunctionsOpaquePersonality;
    g_own_originals = [[NSMapTable alloc] initWithKeyOptions:keys
        valueOptions:NSPointerFunctionsStrongMemory capacity:64];
    g_own_specs = [[NSMapTable alloc] initWithKeyOptions:keys
        valueOptions:NSPointerFunctionsStrongMemory capacity:64];
    g_own_refused = [NSMutableSet set];
    Class rfm = NSClassFromString(@"TGRootFileManager");
    const size_t count = sizeof(kOwnSpecs) / sizeof(kOwnSpecs[0]);
    for (size_t i = 0; i < count; ++i) {
        const OwnSpec *spec = &kOwnSpecs[i];
        if (strcmp(spec->selector, "writeToFilePrivileged:atomically:") == 0) {
            // Categories of Filza's own; each class has its own method.
            for (Class cls in @[NSString.class, NSDictionary.class,
                                NSMutableDictionary.class]) {
                install_own_hook(cls, spec);
            }
        } else if (rfm) {
            // Only methods TGRootFileManager defines itself.
            Method mine = class_getInstanceMethod(rfm,
                sel_registerName(spec->selector));
            Method inherited = class_getInstanceMethod(
                class_getSuperclass(rfm), sel_registerName(spec->selector));
            if (mine && mine != inherited) install_own_hook(rfm, spec);
        }
    }
    NSLog(@"[Tweak] ownership hooks installed: %lu",
          (unsigned long)g_own_originals.count);
}

#pragma mark - Hook Installation

static void installHooks(void) {
    if (!g_chowned_apps) g_chowned_apps = [NSMutableSet new];
    if (!g_chown_queue) g_chown_queue = dispatch_queue_create("com.filza.autochown", DISPATCH_QUEUE_SERIAL);

    Class rfm = NSClassFromString(@"TGRootFileManager");
    if (rfm) {
        Class meta = object_getClass(rfm);
        class_replaceMethod(meta, NSSelectorFromString(@"isRootHelperAvailable"), (IMP)hook_isRootHelperAvailable, "B@:");
        class_replaceMethod(rfm, NSSelectorFromString(@"spawnRootHelper"), (IMP)hook_spawnRootHelper, "i@:");
        class_replaceMethod(rfm, NSSelectorFromString(@"spawnRootHelperIfNeeds"), (IMP)hook_spawnRootHelperIfNeeds, "i@:");
        class_replaceMethod(rfm, NSSelectorFromString(@"respawnRootHelper"), (IMP)hook_respawnRootHelper, "i@:");
        class_replaceMethod(rfm, NSSelectorFromString(@"tryLoadFilzaHelper"), (IMP)hook_tryLoadFilzaHelper, "v@:");
        class_replaceMethod(rfm, NSSelectorFromString(@"createHelperConnectionIfNeeds"), (IMP)hook_createHelperConnectionIfNeeds, "v@:");
        class_replaceMethod(rfm, NSSelectorFromString(@"spawnRoot:args:pid:"), (IMP)hook_spawnRoot_args_pid, "i@:@@^i");
        class_replaceMethod(rfm, NSSelectorFromString(@"sendObjectWithReplySync:"), (IMP)hook_sendObjectWithReplySync, "@@:@");
        class_replaceMethod(rfm, NSSelectorFromString(@"sendObjectWithReplySync:fileDescriptor:"), (IMP)hook_sendObjectWithReplySync_fd, "@@:@^i");
        class_replaceMethod(rfm, NSSelectorFromString(@"sendObjectWithReplySync:fileDescriptor:logintty:"), (IMP)hook_sendObjectWithReplySync_fd_logintty, "@@:@^iB");
        class_replaceMethod(rfm, NSSelectorFromString(@"sendObjectNoReply:"), (IMP)hook_sendObjectNoReply, "v@:@");
        class_replaceMethod(rfm, NSSelectorFromString(@"sendObjectWithReplyAsync:queue:completion:"), (IMP)hook_sendObjectWithReplyAsync, "v@:@@?");

        // Auto-chown .app on first listing of anything inside it.
        Method cod = class_getInstanceMethod(rfm, NSSelectorFromString(@"contentsOfDirectoryAtPath:error:"));
        if (cod) {
            orig_contentsOfDirectory = method_getImplementation(cod);
            method_setImplementation(cod, (IMP)hook_contentsOfDirectory);
        }
    }
    Class zipper = NSClassFromString(@"Zipper");
    if (zipper) {
        Method m;
        m = class_getInstanceMethod(zipper, NSSelectorFromString(@"ZipFiles:toFilePath:currentDirectory:"));
        if (m) { orig_ZipFiles = method_getImplementation(m); method_setImplementation(m, (IMP)hook_ZipFiles); }
        m = class_getInstanceMethod(zipper, NSSelectorFromString(@"unZipFile:toPath:currentDirectory:outMessage:"));
        if (m) { orig_unZipFile = method_getImplementation(m); method_setImplementation(m, (IMP)hook_unZipFile); }
        m = class_getInstanceMethod(zipper, NSSelectorFromString(@"unZipFile:toPath:currentDirectory:withPassword:outMessage:"));
        if (m) { orig_unZipFilePassword = method_getImplementation(m); method_setImplementation(m, (IMP)hook_unZipFilePassword); }
    }

    // The injected load command changes the main binary, which Filza reports
    // as "binary was modified"; that one alert is not shown.
    Class alertCtrl = NSClassFromString(@"TGAlertController");
    if (alertCtrl) {
        Class alertMeta = object_getClass(alertCtrl);
        Method m = class_getClassMethod(alertCtrl, NSSelectorFromString(@"showAlertWithTitle:text:cancelButton:otherButtons:completion:"));
        if (m) {
            orig_showAlert = method_getImplementation(m);
            class_replaceMethod(alertMeta, NSSelectorFromString(@"showAlertWithTitle:text:cancelButton:otherButtons:completion:"),
                (IMP)hook_showAlertWithTitle, "@@:@@@@@");
        }
    }
    // Activation follows Filza's own design: the activation screen is left
    // alone and "device-info" is answered with the real serial and UDID.
    if (rfm) {
        Method info = class_getInstanceMethod(rfm, NSSelectorFromString(@"getDeviceInfo"));
        if (info) method_setImplementation(info, (IMP)hook_getDeviceInfo);
    }

    // Look choice persistence (Filza 5).
    Class preferences = NSClassFromString(@"TGPreferences");
    Method applyLook = preferences ?
        class_getClassMethod(preferences, NSSelectorFromString(@"applyLook:")) : NULL;
    if (applyLook) {
        orig_applyLook = method_getImplementation(applyLook);
        method_setImplementation(applyLook, (IMP)hook_applyLook);
    }
    Class appDelegate = NSClassFromString(@"AppDelegate");
    Method askLook = appDelegate ?
        class_getInstanceMethod(appDelegate, NSSelectorFromString(@"shouldAskForLook")) : NULL;
    if (askLook && applyLook) {
        orig_shouldAskForLook = method_getImplementation(askLook);
        method_setImplementation(askLook, (IMP)hook_shouldAskForLook);
    }

    // Apps Manager fixes
    Class lsWorkspace = NSClassFromString(@"LSApplicationWorkspace");
    if (lsWorkspace) {
        Method m = class_getInstanceMethod(lsWorkspace, NSSelectorFromString(@"allApplications"));
        if (m) { orig_allApplications = method_getImplementation(m); method_setImplementation(m, (IMP)hook_allApplications); }
    }
    Class appItem = NSClassFromString(@"ApplicationItem");
    if (appItem) {
        Method m;
        m = class_getInstanceMethod(appItem, NSSelectorFromString(@"setAppProxy:"));
        if (m) { orig_setAppProxy = method_getImplementation(m); method_setImplementation(m, (IMP)hook_setAppProxy); }
    }
    Class appsVC = NSClassFromString(@"TGApplicationsViewController");
    if (appsVC) {
        Method m = class_getInstanceMethod(appsVC, NSSelectorFromString(@"browserView:didSelectItemAtIndexPath:"));
        if (m) { orig_didSelectItem = method_getImplementation(m); method_setImplementation(m, (IMP)hook_didSelectItem); }
    }

    installOwnershipHooks();
    NSLog(@"[Tweak] All hooks installed");
}

#pragma mark - Exploit (silent, background)

// Shown only when the sandbox escape fails; a successful run stays silent.
static void presentEscapeAlert(NSString *title, NSString *message, int tries) {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIWindow *window = nil;
        for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
            if (![scene isKindOfClass:[UIWindowScene class]]) continue;
            for (UIWindow *candidate in ((UIWindowScene *)scene).windows) {
                if (candidate.isKeyWindow || !window) window = candidate;
            }
        }
        UIViewController *top = window.rootViewController;
        while (top.presentedViewController) top = top.presentedViewController;
        if (!top) {
            // The first window is not up yet; try again shortly.
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC),
                           dispatch_get_main_queue(), ^{
                presentEscapeAlert(title, message, tries);
            });
            return;
        }
        UIAlertController *alert = [UIAlertController
            alertControllerWithTitle:title
                             message:message
                      preferredStyle:UIAlertControllerStyleAlert];
        __block BOOL answered = NO;
        [alert addAction:[UIAlertAction actionWithTitle:@"Copy"
            style:UIAlertActionStyleDefault handler:^(UIAlertAction *action) {
                answered = YES;
                const char *tail = terminus_log_tail();
                UIPasteboard.generalPasteboard.string = (tail && tail[0]) ?
                    [NSString stringWithFormat:@"%@\n--- log ---\n%s",
                        message, tail] : message;
            }]];
        [alert addAction:[UIAlertAction actionWithTitle:@"OK"
            style:UIAlertActionStyleCancel handler:^(UIAlertAction *action) {
                answered = YES;
            }]];
        [top presentViewController:alert animated:YES completion:nil];
        // UIKit drops a presentation that starts while another controller
        // is still appearing or going away (the UI-look chooser, Filza's own
        // startup alerts). Without this the failure stayed invisible.
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC),
                       dispatch_get_main_queue(), ^{
            if (!answered && tries < 5 && !alert.presentingViewController) {
                presentEscapeAlert(title, message, tries + 1);
            }
        });
    });
}

static void presentEscapeFailure(NSString *message) {
    presentEscapeAlert(@"Sandbox escape failed", message, 0);
}

// The first directory listing runs before access is granted and caches its
// error; reload every open file browser once the sandbox is open.
static void reloadFileBrowsers(UIViewController *controller) {
    if (!controller) return;
    SEL reload = NSSelectorFromString(@"doLoadingPage");
    if ([controller isKindOfClass:NSClassFromString(@"TGFileSystemListViewController")] &&
        [controller respondsToSelector:reload]) {
        ((void (*)(id, SEL))objc_msgSend)(controller, reload);
    }
    for (UIViewController *child in controller.childViewControllers) {
        reloadFileBrowsers(child);
    }
    if (controller.presentedViewController) {
        reloadFileBrowsers(controller.presentedViewController);
    }
}

static BOOL runExploit(void) {
    if (terminus_os_supported()) {
        NSLog(@"[Tweak] iOS 27.0-27.2.1: running Terminus...");
        // A run that never returns would otherwise leave empty folders and
        // no message at all.
        __block BOOL finished = NO;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 300 * NSEC_PER_SEC),
                       dispatch_get_main_queue(), ^{
            if (finished) return;
            const char *step = terminus_last_log_line();
            presentEscapeAlert(@"Sandbox escape is still running",
                [NSString stringWithFormat:
                    @"It has not finished after 5 minutes.\nLast step: %s\n"
                    @"Keep the app open. If nothing changes, reboot the "
                    @"device, wait about two minutes after unlocking, then "
                    @"open the app again.", (step && step[0]) ? step : "none"],
                0);
        });
        int tret = terminus_sandbox_escape();
        dispatch_async(dispatch_get_main_queue(), ^{ finished = YES; });
        NSLog(@"[Tweak] terminus_sandbox_escape returned %d", tret);
        if (tret != 0) {
            const char *status = terminus_last_status();
            presentEscapeFailure([NSString stringWithFormat:@"%s\n(code %d)",
                status ?: "no status recorded", tret]);
        }
        return tret == 0;
    }

    NSLog(@"[Tweak] Running kexploit...");
    int kret = kexploit_opa334();
    if (kret != 0) {
        NSLog(@"[Tweak] kexploit failed: %d", kret);
        presentEscapeFailure([NSString stringWithFormat:
            @"Kernel exploit failed (code %d).", kret]);
        return NO;
    }
    g_legacy_krw_ready = YES;

    NSLog(@"[Tweak] kexploit succeeded, escaping sandbox...");
    uint64_t self_proc_addr = proc_self();
    int sret = sandbox_escape(self_proc_addr);
    NSLog(@"[Tweak] sandbox_escape returned %d", sret);
    if (sret != 0) {
        presentEscapeFailure([NSString stringWithFormat:
            @"Sandbox escape failed (code %d).", sret]);
    }

    // For root-owned paths that fail DAC, use apfs_own(path, 501, 501) to
    // flip on-disk ownership to mobile before opening. Example:
    //     if (apfs_own("/var/root/.somefile", 501, 501) == 0) { ... }

    // Auto-chown runs lazily via the contentsOfDirectoryAtPath: hook: the
    // first time Filza lists anything inside /var/containers/Bundle/Application/
    // <UUID>/<Name>.app, apfs_own_tree fires on that .app in the background.
    return sret == 0;
}

#pragma mark - Ownership self-test (launch argument, development only)

// --own-test=<dir>[,<dir>...] creates and removes a directory inside each
// <dir> through Filza's own file manager and writes what happened to
// Documents/own_test.txt. With --own-dry only the owners are reported.
static void runOwnershipSelfTest(void) {
    NSString *list = nil;
    for (NSString *argument in NSProcessInfo.processInfo.arguments) {
        if ([argument hasPrefix:@"--own-test="]) {
            list = [argument substringFromIndex:11];
        }
    }
    for (NSString *argument in NSProcessInfo.processInfo.arguments) {
        // --own-restore=<path>:<uid>:<gid>
        if (![argument hasPrefix:@"--own-restore="]) continue;
        NSArray<NSString *> *parts = [[argument substringFromIndex:14]
            componentsSeparatedByString:@":"];
        if (parts.count != 3) continue;
        int restored = terminus_set_owner(@[parts[0]],
            (uid_t)parts[1].intValue, (gid_t)parts[2].intValue);
        struct stat st = {0};
        lstat(parts[0].fileSystemRepresentation, &st);
        [[NSString stringWithFormat:@"restore %@ -> %d, now uid=%u gid=%u\n",
            parts[0], restored, st.st_uid, st.st_gid]
            writeToFile:[NSHomeDirectory() stringByAppendingPathComponent:
                [NSString stringWithFormat:@"Documents/own_restore_%@.txt",
                    parts[0].lastPathComponent]]
             atomically:YES encoding:NSUTF8StringEncoding error:nil];
    }
    if (!list.length) return;
    BOOL dry = [NSProcessInfo.processInfo.arguments containsObject:@"--own-dry"];
    NSMutableString *report = [NSMutableString string];
    id manager = ((id (*)(id, SEL))objc_msgSend)(
        NSClassFromString(@"TGRootFileManager"), NSSelectorFromString(@"sharedManager"));
    for (NSString *directory in [list componentsSeparatedByString:@","]) {
        struct stat st = {0};
        int rc = lstat(directory.fileSystemRepresentation, &st);
        [report appendFormat:@"%@ lstat=%d uid=%u gid=%u mode=%o writable=%d\n",
            directory, rc, st.st_uid, st.st_gid, st.st_mode & 07777,
            access(directory.fileSystemRepresentation, W_OK) == 0];
        if (dry || rc != 0) continue;
        NSString *probe = [directory stringByAppendingPathComponent:@"terminus_own_test"];
        NSError *error = nil;
        BOOL made = [(NSFileManager *)manager createDirectoryAtPath:probe
            withIntermediateDirectories:NO attributes:nil error:&error];
        [report appendFormat:@"  create %@ -> %d %@\n", probe, made,
            error.localizedDescription ?: @""];
        error = nil;
        BOOL removed = made && [(NSFileManager *)manager removeItemAtPath:probe
                                                                    error:&error];
        lstat(directory.fileSystemRepresentation, &st);
        [report appendFormat:@"  remove -> %d %@; now uid=%u gid=%u mode=%o\n",
            removed, error.localizedDescription ?: @"", st.st_uid, st.st_gid,
            st.st_mode & 07777];
    }
    const char *tail = terminus_log_tail();
    [report appendFormat:@"--- log ---\n%s\n", tail ?: ""];
    [report writeToFile:[NSHomeDirectory()
        stringByAppendingPathComponent:@"Documents/own_test.txt"]
             atomically:YES encoding:NSUTF8StringEncoding error:nil];
}

#pragma mark - Entry Point

__attribute__((constructor)) void TweakInit(void) {
    installHooks();

    // Check if sandbox is already escaped
    int fd = open("/var/mobile/.sbx_check", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        close(fd); unlink("/var/mobile/.sbx_check");
        NSLog(@"[Tweak] Sandbox already escaped");
        return;
    }

    // iOS 27.0-27.2.1: tokens issued earlier in this boot open the sandbox
    // again without touching the kernel.
    if (terminus_os_supported() && terminus_consume_cached_tokens()) {
        NSLog(@"[Tweak] Sandbox escaped with cached Terminus tokens");
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            runOwnershipSelfTest();
        });
        return;
    }

    // Run exploit AFTER app finishes launching (UIKit must be ready for offsets_init
    // which uses UIDevice.currentDevice.systemVersion)
    [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidFinishLaunchingNotification
        object:nil queue:nil usingBlock:^(NSNotification *note) {
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            if (!runExploit()) return;
            runOwnershipSelfTest();
            dispatch_async(dispatch_get_main_queue(), ^{
                for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
                    if (![scene isKindOfClass:UIWindowScene.class]) continue;
                    for (UIWindow *window in ((UIWindowScene *)scene).windows) {
                        reloadFileBrowsers(window.rootViewController);
                    }
                }
            });
        });
    }];
}
