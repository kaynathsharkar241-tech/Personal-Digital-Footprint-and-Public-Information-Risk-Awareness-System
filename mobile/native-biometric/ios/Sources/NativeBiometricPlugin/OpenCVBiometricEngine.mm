#import "OpenCVBiometricEngine.h"
#import <Security/Security.h>
#import <CommonCrypto/CommonDigest.h>
#import <opencv2/core.hpp>
#import <opencv2/imgcodecs.hpp>
#import <opencv2/imgproc.hpp>
#import <opencv2/objdetect/face.hpp>

#include <cmath>
#include <cstring>
#include <algorithm>
#include <stdexcept>
#include <vector>

namespace {
static NSString * const PMKeychainService = @"org.privacymonitor.native-biometric-template.v1";
static NSString * const PMYuNet = @"face_detection_yunet_2023mar.onnx";
static NSString * const PMSFace = @"face_recognition_sface_2021dec.onnx";
static NSString * const PMYuNetSHA256 = @"8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4";
static NSString * const PMSFaceSHA256 = @"0ba9fbfa01b5270c96627c4ef784da859931e02f04419c829e83484087c34e79";

struct FaceData {
    std::vector<float> feature;
    double yaw;
    double brightness;
    double sharpness;
};


NSString *FileSHA256(NSString *path) {
    NSData *data = [NSData dataWithContentsOfFile:path options:NSDataReadingMappedIfSafe error:nil];
    if (!data) return @"";
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(data.bytes, (CC_LONG)data.length, digest);
    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) [hex appendFormat:@"%02x", digest[i]];
    return hex;
}

NSString *AccountKey(NSString *accountId) {
    NSData *data = [accountId dataUsingEncoding:NSUTF8StringEncoding];
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(data.bytes, (CC_LONG)data.length, digest);
    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) [hex appendFormat:@"%02x", digest[i]];
    return hex;
}

NSDictionary *Failure(NSString *status, NSString *reason) {
    return @{ @"status": status, @"reason": reason };
}

std::vector<uchar> DecodeBase64(NSString *encoded) {
    NSString *payload = encoded;
    NSRange comma = [encoded rangeOfString:@","];
    if (comma.location != NSNotFound) payload = [encoded substringFromIndex:comma.location + 1];
    NSData *data = [[NSData alloc] initWithBase64EncodedString:payload options:0];
    if (!data || data.length == 0 || data.length > 5 * 1024 * 1024) {
        throw std::runtime_error("Image data is invalid or exceeds 5 MB.");
    }
    const uchar *bytes = static_cast<const uchar *>(data.bytes);
    return std::vector<uchar>(bytes, bytes + data.length);
}

FaceData Analyze(NSString *encoded, NSString *modelDirectory) {
    NSString *yunetPath = [modelDirectory stringByAppendingPathComponent:PMYuNet];
    NSString *sfacePath = [modelDirectory stringByAppendingPathComponent:PMSFace];
    if (![[NSFileManager defaultManager] fileExistsAtPath:yunetPath] ||
        ![[NSFileManager defaultManager] fileExistsAtPath:sfacePath]) {
        throw std::runtime_error("Packaged YuNet/SFace model assets are missing.");
    }
    if (![FileSHA256(yunetPath) isEqualToString:PMYuNetSHA256] ||
        ![FileSHA256(sfacePath) isEqualToString:PMSFaceSHA256]) {
        throw std::runtime_error("Packaged biometric model checksum validation failed.");
    }

    cv::Mat image = cv::imdecode(DecodeBase64(encoded), cv::IMREAD_COLOR);
    if (image.empty()) throw std::runtime_error("Image could not be decoded.");
    if (static_cast<long long>(image.cols) * image.rows > 16000000LL) {
        throw std::runtime_error("Image dimensions are too large.");
    }
    int maxDim = std::max(image.cols, image.rows);
    if (maxDim > 1280) {
        double scale = 1280.0 / maxDim;
        cv::resize(image, image, cv::Size((int)std::round(image.cols * scale), (int)std::round(image.rows * scale)));
    }

    cv::Mat gray, laplacian;
    cv::cvtColor(image, gray, cv::COLOR_BGR2GRAY);
    double brightness = cv::mean(gray)[0];
    cv::Laplacian(gray, laplacian, CV_64F);
    cv::Scalar mean, stddev;
    cv::meanStdDev(laplacian, mean, stddev);
    double sharpness = stddev[0] * stddev[0];
    if (brightness < 40 || brightness > 225) throw std::runtime_error("Improve the image lighting.");
    if (sharpness < 35) throw std::runtime_error("Image is too blurry.");

    auto detector = cv::FaceDetectorYN::create([yunetPath UTF8String], "", cv::Size(320, 320), 0.85f, 0.3f, 5000);
    auto recognizer = cv::FaceRecognizerSF::create([sfacePath UTF8String], "");
    detector->setInputSize(image.size());
    cv::Mat faces;
    detector->detect(image, faces);
    if (faces.rows != 1) throw std::runtime_error("Exactly one visible face is required.");

    float *row = faces.ptr<float>(0);
    if (std::min(row[2], row[3]) < 100) throw std::runtime_error("Move closer to the camera.");
    cv::Mat aligned, feature;
    recognizer->alignCrop(image, faces.row(0), aligned);
    recognizer->feature(aligned, feature);
    feature = feature.reshape(1, 1);
    feature.convertTo(feature, CV_32F);
    std::vector<float> vector(feature.total());
    std::memcpy(vector.data(), feature.ptr<float>(), vector.size() * sizeof(float));
    if (vector.size() != 128) throw std::runtime_error("Unexpected SFace feature dimensions.");
    double eyeMid = (row[4] + row[6]) / 2.0;
    double yaw = (row[8] - eyeMid) / std::max(1.0f, row[2]);
    return { vector, yaw, brightness, sharpness };
}

NSData *FeatureData(const std::vector<float> &feature) {
    return [NSData dataWithBytes:feature.data() length:feature.size() * sizeof(float)];
}

bool SaveTemplate(NSString *accountId, NSData *data) {
    NSString *account = AccountKey(accountId);
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: PMKeychainService,
        (__bridge id)kSecAttrAccount: account
    };
    SecItemDelete((__bridge CFDictionaryRef)query);
    NSMutableDictionary *item = [query mutableCopy];
    item[(__bridge id)kSecValueData] = data;
    item[(__bridge id)kSecAttrAccessible] = (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
    return SecItemAdd((__bridge CFDictionaryRef)item, nullptr) == errSecSuccess;
}

NSData *LoadTemplate(NSString *accountId) {
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: PMKeychainService,
        (__bridge id)kSecAttrAccount: AccountKey(accountId),
        (__bridge id)kSecReturnData: @YES,
        (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne
    };
    CFTypeRef result = nullptr;
    OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
    if (status != errSecSuccess || !result) return nil;
    return CFBridgingRelease(result);
}

double Cosine(const std::vector<float> &a, const std::vector<float> &b) {
    if (a.size() != b.size() || a.empty()) return -1;
    double dot = 0, aa = 0, bb = 0;
    for (size_t i = 0; i < a.size(); i++) {
        dot += a[i] * b[i]; aa += a[i] * a[i]; bb += b[i] * b[i];
    }
    if (aa <= 0 || bb <= 0) return -1;
    return dot / (std::sqrt(aa) * std::sqrt(bb));
}

std::vector<float> VectorFromData(NSData *data) {
    if (data.length != 128 * sizeof(float)) throw std::runtime_error("Stored SFace template has an invalid length.");
    std::vector<float> values(128);
    std::memcpy(values.data(), data.bytes, data.length);
    return values;
}
}

@implementation PMOpenCVBiometricEngine
+ (NSDictionary *)isAvailableIn:(NSString *)modelDirectory {
    try {
        NSString *yunet = [modelDirectory stringByAppendingPathComponent:PMYuNet];
        NSString *sface = [modelDirectory stringByAppendingPathComponent:PMSFace];
        BOOL ok = [[NSFileManager defaultManager] fileExistsAtPath:yunet] &&
                  [[NSFileManager defaultManager] fileExistsAtPath:sface];
        if (!ok) return Failure(@"unavailable", @"YuNet/SFace model assets are missing from the app bundle.");
        if (![FileSHA256(yunet) isEqualToString:PMYuNetSHA256] ||
            ![FileSHA256(sface) isEqualToString:PMSFaceSHA256]) {
            return Failure(@"unavailable", @"Packaged biometric model checksum validation failed.");
        }
        cv::FaceDetectorYN::create([yunet UTF8String], "", cv::Size(320,320));
        cv::FaceRecognizerSF::create([sface UTF8String], "");
        return @{ @"status": @"available", @"available": @YES, @"method": @"opencv_yunet_sface_native" };
    } catch (const std::exception &exception) {
        return Failure(@"unavailable", [NSString stringWithUTF8String:exception.what()]);
    }
}
+ (NSDictionary *)inspect:(NSString *)imageBase64 modelDirectory:(NSString *)modelDirectory {
    try {
        FaceData face = Analyze(imageBase64, modelDirectory);
        return @{ @"status": @"passed", @"faceCount": @1, @"brightness": @(face.brightness),
                  @"sharpness": @(face.sharpness), @"method": @"opencv_yunet_sface_native" };
    } catch (const std::exception &exception) {
        return Failure(@"failed", [NSString stringWithUTF8String:exception.what()]);
    }
}
+ (NSDictionary *)enroll:(NSString *)imageBase64 accountId:(NSString *)accountId modelDirectory:(NSString *)modelDirectory {
    try {
        if (accountId.length == 0 || accountId.length > 256) return Failure(@"inconclusive", @"Account identifier is invalid.");
        if (LoadTemplate(accountId)) return Failure(@"already_enrolled", @"An on-device template already exists and was not overwritten.");
        FaceData face = Analyze(imageBase64, modelDirectory);
        if (!SaveTemplate(accountId, FeatureData(face.feature))) return Failure(@"inconclusive", @"Could not store the encrypted template in Keychain.");
        return @{ @"status": @"enrolled", @"method": @"opencv_sface_native",
                  @"message": @"A derived face template was stored in device Keychain. The source image was not stored by this plugin." };
    } catch (const std::exception &exception) {
        return Failure(@"failed", [NSString stringWithUTF8String:exception.what()]);
    }
}
+ (NSDictionary *)verify:(NSArray<NSString *> *)frames accountId:(NSString *)accountId threshold:(double)threshold calibrated:(BOOL)calibrated modelDirectory:(NSString *)modelDirectory {
    try {
        if (!calibrated || !std::isfinite(threshold) || threshold <= 0 || threshold >= 1) {
            return Failure(@"inconclusive", @"A validated, calibrated SFace threshold is required for local comparison.");
        }
        if (frames.count != 3) return Failure(@"inconclusive", @"Exactly three camera frames are required.");
        NSData *stored = LoadTemplate(accountId);
        if (!stored) return Failure(@"not_enrolled", @"No on-device enrollment template exists for this account.");
        std::vector<float> enrolled = VectorFromData(stored);
        std::vector<FaceData> faces;
        for (NSString *frame in frames) faces.push_back(Analyze(frame, modelDirectory));
        bool movement = std::abs(faces[1].yaw - faces[0].yaw) >= 0.025 &&
                        std::abs(faces[2].yaw - faces[0].yaw) <= 0.04;
        NSMutableArray *scores = [NSMutableArray array];
        bool matches = true;
        for (const auto &face : faces) {
            double score = Cosine(enrolled, face.feature);
            [scores addObject:@(score)];
            if (score < threshold) matches = false;
        }
        NSDictionary *common = @{
            @"similarities": scores,
            @"movementObserved": @(movement),
            @"method": @"opencv_sface_native",
            @"livenessNotice": @"Three-frame head-movement heuristic only; this is not certified anti-spoofing or proof of physical presence."
        };
        if (!movement) {
            NSMutableDictionary *result = [common mutableCopy];
            result[@"status"] = @"inconclusive";
            result[@"reason"] = @"The requested head-turn and return movement was not detected clearly.";
            return result;
        }
        if (!matches) {
            NSMutableDictionary *result = [common mutableCopy];
            result[@"status"] = @"not_matched";
            result[@"reason"] = @"One or more frames did not meet the calibrated similarity threshold.";
            return result;
        }
        NSMutableDictionary *result = [common mutableCopy];
        result[@"status"] = @"verified_local";
        result[@"reason"] = @"On-device SFace comparison passed. This result is local to this device and is not server authorization.";
        return result;
    } catch (const std::exception &exception) {
        return Failure(@"inconclusive", [NSString stringWithUTF8String:exception.what()]);
    }
}
+ (NSDictionary *)deleteEnrollment:(NSString *)accountId {
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: PMKeychainService,
        (__bridge id)kSecAttrAccount: AccountKey(accountId)
    };
    OSStatus status = SecItemDelete((__bridge CFDictionaryRef)query);
    return @{ @"status": (status == errSecSuccess || status == errSecItemNotFound) ? @"passed" : @"inconclusive",
              @"message": @"On-device biometric template deletion requested." };
}
@end
