#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN
@interface PMOpenCVBiometricEngine : NSObject
+ (NSDictionary *)isAvailableIn:(NSString *)modelDirectory;
+ (NSDictionary *)inspect:(NSString *)imageBase64 modelDirectory:(NSString *)modelDirectory;
+ (NSDictionary *)enroll:(NSString *)imageBase64 accountId:(NSString *)accountId modelDirectory:(NSString *)modelDirectory;
+ (NSDictionary *)verify:(NSArray<NSString *> *)frames accountId:(NSString *)accountId threshold:(double)threshold calibrated:(BOOL)calibrated modelDirectory:(NSString *)modelDirectory;
+ (NSDictionary *)deleteEnrollment:(NSString *)accountId;
@end
NS_ASSUME_NONNULL_END
