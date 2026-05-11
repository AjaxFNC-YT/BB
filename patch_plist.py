#!/usr/bin/env python3
"""
patch_plist.py - Patches the IPA's Info.plist to enable Files app access
Run this BEFORE re-signing and installing the IPA.

Usage:
    python3 patch_plist.py Payload/fangkuaipintu-mobile.app/Info.plist
"""

import plistlib
import sys
import os

def patch_plist(plist_path):
    if not os.path.exists(plist_path):
        print(f"Error: {plist_path} not found")
        sys.exit(1)

    with open(plist_path, 'rb') as f:
        plist = plistlib.load(f)

    # These two keys make the app's Documents folder visible in the Files app
    # under "On My iPhone" > AppName
    plist['UIFileSharingEnabled'] = True
    plist['LSSupportsOpeningDocumentsInPlace'] = True

    with open(plist_path, 'wb') as f:
        plistlib.dump(plist, f)

    print(f"✅ Patched {plist_path}")
    print("   - UIFileSharingEnabled = YES")
    print("   - LSSupportsOpeningDocumentsInPlace = YES")
    print("")
    print("The app's Documents folder will now show in:")
    print("   Files app > On My iPhone > fangkuaipintu-mobile")
    print("")
    print("Dumped JS files will be in the 'BBDump' subfolder.")

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: python3 patch_plist.py <path/to/Info.plist>")
        print("Example: python3 patch_plist.py Payload/fangkuaipintu-mobile.app/Info.plist")
        sys.exit(1)

    patch_plist(sys.argv[1])
