#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <IOSurface/IOSurface.h>

// A bounded release check, with no UI, extra entitlements or persistent changes.
static NSDictionary *check(id<MTLDevice> device, MTLPixelFormat format, BOOL surfaceBacked) {
    const NSUInteger width = 8, height = 8, row = 256;
    const NSUInteger bytes = format == MTLPixelFormatBGRA8Unorm ? 4 : 8;
    MTLTextureDescriptor *d = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:format
        width:width height:height mipmapped:NO];
    d.usage = MTLTextureUsageRenderTarget | MTLTextureUsageShaderRead;
    d.storageMode = surfaceBacked ? MTLStorageModeShared : MTLStorageModePrivate;
    id<MTLTexture> texture;
    if (surfaceBacked) {
        IOSurfaceRef surface = IOSurfaceCreate((__bridge CFDictionaryRef)@{
            (__bridge NSString *)kIOSurfaceWidth:@(width), (__bridge NSString *)kIOSurfaceHeight:@(height),
            (__bridge NSString *)kIOSurfaceBytesPerRow:@(row), (__bridge NSString *)kIOSurfaceBytesPerElement:@(bytes),
            (__bridge NSString *)kIOSurfaceAllocSize:@(row * height),
            (__bridge NSString *)kIOSurfacePixelFormat:@(bytes == 4 ? 0x42475241 : 0x52476841)});
        if (!surface) return @{ @"passed":@NO, @"stage":@"IOSurfaceCreate" };
        texture = [device newTextureWithDescriptor:d iosurface:surface plane:0];
        CFRelease(surface);
    } else {
        texture = [device newTextureWithDescriptor:d];
    }
    if (!texture) return @{ @"passed":@NO, @"stage":@"textureCreate" };
    id<MTLBuffer> output = [device newBufferWithLength:row * height options:MTLResourceStorageModeShared];
    id<MTLCommandQueue> queue = [device newCommandQueue];
    id<MTLCommandBuffer> command = [queue commandBuffer];
    if (!output || !command) return @{ @"passed":@NO, @"stage":@"commandCreate" };
    MTLRenderPassDescriptor *pass = [MTLRenderPassDescriptor renderPassDescriptor];
    pass.colorAttachments[0].texture = texture;
    pass.colorAttachments[0].loadAction = MTLLoadActionClear;
    pass.colorAttachments[0].storeAction = MTLStoreActionStore;
    pass.colorAttachments[0].clearColor = MTLClearColorMake(.2, .45, .8, 1);
    id<MTLRenderCommandEncoder> render = [command renderCommandEncoderWithDescriptor:pass];
    if (!render) return @{ @"passed":@NO, @"stage":@"renderEncoder" };
    [render endEncoding];
    id<MTLBlitCommandEncoder> blit = [command blitCommandEncoder];
    if (!blit) return @{ @"passed":@NO, @"stage":@"blitEncoder" };
    [blit copyFromTexture:texture sourceSlice:0 sourceLevel:0 sourceOrigin:MTLOriginMake(0, 0, 0)
        sourceSize:MTLSizeMake(width, height, 1) toBuffer:output destinationOffset:0
        destinationBytesPerRow:row destinationBytesPerImage:row * height];
    [blit endEncoding];
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    [command addCompletedHandler:^(id<MTLCommandBuffer> b) { dispatch_semaphore_signal(done); }];
    [command commit];
    BOOL timeout = dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 8 * NSEC_PER_SEC)) != 0;
    BOOL correct = NO;
    if (!timeout && command.status == MTLCommandBufferStatusCompleted) {
        if (bytes == 4) {
            uint8_t *p = output.contents;
            correct = abs(p[0] - 204) <= 1 && abs(p[1] - 115) <= 1 && abs(p[2] - 51) <= 1 && p[3] == 255;
        } else {
            uint16_t *p = output.contents;
            correct = abs(p[0] - 0x3266) <= 1 && abs(p[1] - 0x3733) <= 1 && abs(p[2] - 0x3a66) <= 1 && p[3] == 0x3c00;
        }
    }
    return @{ @"format":@(format), @"storage":surfaceBacked ? @"IOSurface-shared" : @"private",
        @"timedOut":@(timeout), @"commandStatus":@(command.status), @"colorReadbackCorrect":@(correct),
        @"passed":@(correct), @"errorDomain":command.error.domain ?: @"", @"errorCode":@(command.error.code) };
}

int main(void) {
    @autoreleasepool {
        @try {
            id<MTLDevice> device = MTLCreateSystemDefaultDevice();
            if (!device) return 1;
            NSMutableArray *checks = [NSMutableArray array];
            BOOL passed = YES;
            for (NSNumber *format in @[@(MTLPixelFormatBGRA8Unorm), @(MTLPixelFormatRGBA16Float)]) {
                for (NSNumber *surface in @[@NO, @YES]) {
                    NSDictionary *result = check(device, format.unsignedIntegerValue, surface.boolValue);
                    [checks addObject:result]; passed &= [result[@"passed"] boolValue];
                }
            }
            NSDictionary *report = @{ @"devicePresent":@YES, @"deviceName":device.name ?: @"",
                @"checks":checks, @"passed":@(passed), @"performanceBenchmark":@NO };
            NSData *json = [NSJSONSerialization dataWithJSONObject:report options:0 error:NULL];
            fwrite(json.bytes, 1, json.length, stdout); putchar('\n');
            return passed ? 0 : 1;
        } @catch (NSException *exception) {
            fprintf(stderr, "%s: %s\n", exception.name.UTF8String, exception.reason.UTF8String);
            return 2;
        }
    }
}
