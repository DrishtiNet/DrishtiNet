/*
 * [INPUT]: A native pairing request after consent, the app signing entitlement, and macOS TCC status.
 * [OUTPUT]: The bounded UTF-8 contents of one visible pairing QR or a terminal status.
 * [POS]: Owns the AVFoundation capture session on one serial queue. Video frames stay in AVFoundation.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
#import <AVFoundation/AVFoundation.h>
#import <Foundation/Foundation.h>
#import <Security/SecTask.h>

#include <stdint.h>

typedef void (*DNCameraReply)(uint64_t, int32_t, const uint8_t *, uintptr_t);

enum {
    DNFound = 0,
    DNUnavailable = 1,
    DNDenied = 2,
    DNCanceled = 3,
    DNExpired = 4,
    DNAmbiguous = 5,
};

@interface DNPairingCamera : NSObject <AVCaptureMetadataOutputObjectsDelegate>
@property(nonatomic) uint64_t request;
@property(nonatomic) DNCameraReply reply;
@property(nonatomic, strong) AVCaptureSession *capture;
@property(nonatomic, strong) AVCaptureMetadataOutput *output;
@property(nonatomic, strong) NSArray *observers;
@end

static DNPairingCamera *activeCamera;
static NSString *const invitationPrefix = @"DRISHTINET-PAIR-QR1:";
static const NSUInteger maxInvitationBytes = 1300;
static const int64_t scanSeconds = 30;

static dispatch_queue_t cameraQueue(void) {
    static dispatch_queue_t queue;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        queue = dispatch_queue_create("dev.drishtinet.pairing-camera", DISPATCH_QUEUE_SERIAL);
    });
    return queue;
}

static BOOL cameraEntitled(void) {
    if (![[NSBundle mainBundle] objectForInfoDictionaryKey:@"NSCameraUsageDescription"]) {
        return NO;
    }
    SecTaskRef task = SecTaskCreateFromSelf(kCFAllocatorDefault);
    if (task == NULL) {
        return NO;
    }
    CFTypeRef value = SecTaskCopyValueForEntitlement(task, CFSTR("com.apple.security.device.camera"), NULL);
    BOOL permitted = value != NULL && CFEqual(value, kCFBooleanTrue);
    if (value != NULL) {
        CFRelease(value);
    }
    CFRelease(task);
    return permitted;
}

static void finish(uint64_t request, int32_t status, NSData *data) {
    DNPairingCamera *owner = activeCamera;
    if (owner == nil || owner.request != request) {
        return;
    }
    activeCamera = nil;
    [owner.output setMetadataObjectsDelegate:nil queue:NULL];
    for (id observer in owner.observers) {
        [[NSNotificationCenter defaultCenter] removeObserver:observer];
    }
    if (owner.capture.isRunning) {
        [owner.capture stopRunning];
    }
    owner.reply(request, status, data.bytes, data.length);
}

@implementation DNPairingCamera
- (void)captureOutput:(AVCaptureOutput *)output
    didOutputMetadataObjects:(NSArray<__kindof AVMetadataObject *> *)objects
    fromConnection:(AVCaptureConnection *)connection {
    (void)output;
    (void)connection;
    NSString *matched = nil;
    for (AVMetadataObject *object in objects) {
        if (![object isKindOfClass:[AVMetadataMachineReadableCodeObject class]]) {
            continue;
        }
        NSString *text = [(AVMetadataMachineReadableCodeObject *)object stringValue];
        if (text.length > maxInvitationBytes || ![text hasPrefix:invitationPrefix]) {
            continue;
        }
        if (matched != nil && ![matched isEqualToString:text]) {
            uint64_t request = self.request;
            dispatch_async(cameraQueue(), ^{ finish(request, DNAmbiguous, nil); });
            return;
        }
        matched = text;
    }
    if (matched != nil) {
        NSData *encoded = [matched dataUsingEncoding:NSASCIIStringEncoding allowLossyConversion:NO];
        if (encoded != nil && encoded.length <= maxInvitationBytes) {
            uint64_t request = self.request;
            dispatch_async(cameraQueue(), ^{ finish(request, DNFound, encoded); });
        }
    }
}
@end

static void beginCapture(uint64_t request) {
    DNPairingCamera *owner = activeCamera;
    if (owner == nil || owner.request != request) {
        return;
    }
    if ([AVCaptureDevice authorizationStatusForMediaType:AVMediaTypeVideo] != AVAuthorizationStatusAuthorized) {
        finish(request, DNDenied, nil);
        return;
    }
    AVCaptureDevice *device = [AVCaptureDevice defaultDeviceWithMediaType:AVMediaTypeVideo];
    if (device == nil) {
        finish(request, DNUnavailable, nil);
        return;
    }
    AVCaptureDeviceInput *input = [AVCaptureDeviceInput deviceInputWithDevice:device error:NULL];
    AVCaptureSession *session = [[AVCaptureSession alloc] init];
    AVCaptureMetadataOutput *output = [[AVCaptureMetadataOutput alloc] init];
    if (input == nil || ![session canAddInput:input] || ![session canAddOutput:output]) {
        finish(request, DNUnavailable, nil);
        return;
    }
    [session addInput:input];
    [session addOutput:output];
    if (![output.availableMetadataObjectTypes containsObject:AVMetadataObjectTypeQRCode]) {
        finish(request, DNUnavailable, nil);
        return;
    }
    output.metadataObjectTypes = @[AVMetadataObjectTypeQRCode];
    [output setMetadataObjectsDelegate:owner queue:cameraQueue()];
    owner.capture = session;
    owner.output = output;
    NSNotificationCenter *center = [NSNotificationCenter defaultCenter];
    void (^stopOnFailure)(NSNotification *) = ^(NSNotification *notification) {
        (void)notification;
        dispatch_async(cameraQueue(), ^{ finish(request, DNUnavailable, nil); });
    };
    owner.observers = @[
        [center addObserverForName:AVCaptureSessionRuntimeErrorNotification object:session queue:nil usingBlock:stopOnFailure],
        [center addObserverForName:AVCaptureSessionWasInterruptedNotification object:session queue:nil usingBlock:stopOnFailure],
    ];
    [session startRunning];
    if (!session.isRunning) {
        finish(request, DNUnavailable, nil);
    }
}

void drishti_pairing_camera_start(uint64_t request, DNCameraReply reply) {
    dispatch_async(cameraQueue(), ^{
        if (activeCamera != nil || !cameraEntitled()) {
            reply(request, DNUnavailable, NULL, 0);
            return;
        }
        DNPairingCamera *owner = [[DNPairingCamera alloc] init];
        owner.request = request;
        owner.reply = reply;
        activeCamera = owner;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, scanSeconds * NSEC_PER_SEC), cameraQueue(), ^{
            finish(request, DNExpired, nil);
        });

        switch ([AVCaptureDevice authorizationStatusForMediaType:AVMediaTypeVideo]) {
            case AVAuthorizationStatusAuthorized:
                beginCapture(request);
                break;
            case AVAuthorizationStatusNotDetermined:
                [AVCaptureDevice requestAccessForMediaType:AVMediaTypeVideo completionHandler:^(BOOL granted) {
                    dispatch_async(cameraQueue(), ^{
                        if (granted) {
                            beginCapture(request);
                        } else {
                            finish(request, DNDenied, nil);
                        }
                    });
                }];
                break;
            default:
                finish(request, DNDenied, nil);
                break;
        }
    });
}

void drishti_pairing_camera_cancel(uint64_t request) {
    dispatch_async(cameraQueue(), ^{
        finish(request, DNCanceled, nil);
    });
}
