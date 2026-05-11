# BBDumper - Block Blast JS Decryption Dumper
# Theos Makefile for building the dylib

THEOS_DEVICE_IP = localhost
THEOS_DEVICE_PORT = 2222

TARGET = iphone:clang:latest:14.0
ARCHS = arm64

INSTALL_TARGET_PROCESSES = fangkuaipintu-mobile

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = BBDumper

BBDumper_FILES = Tweak.xm
BBDumper_CFLAGS = -fobjc-arc -Wno-deprecated-declarations
BBDumper_FRAMEWORKS = Foundation UIKit
BBDumper_LIBRARIES = substrate

include $(THEOS_MAKE_PATH)/tweak.mk

after-install::
	install.exec "killall -9 fangkuaipintu-mobile" || true
