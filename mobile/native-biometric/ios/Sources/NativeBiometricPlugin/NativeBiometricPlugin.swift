import Foundation
import Capacitor

@objc(NativeBiometricPlugin)
public class NativeBiometricPlugin: CAPPlugin, CAPBridgedPlugin {
    public let identifier = "NativeBiometricPlugin"
    public let jsName = "NativeBiometric"
    public let pluginMethods: [CAPPluginMethod] = [
        CAPPluginMethod(name: "isAvailable", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "inspect", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "enroll", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "verifySequence", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "deleteEnrollment", returnType: CAPPluginReturnPromise)
    ]

    private var modelDirectory: String {
        let appPublic = Bundle.main.bundleURL.appendingPathComponent("public", isDirectory: true)
            .appendingPathComponent("biometric", isDirectory: true)
        if FileManager.default.fileExists(atPath: appPublic.path) {
            return appPublic.path
        }
        let pluginBundle = Bundle(for: NativeBiometricPlugin.self)
        return pluginBundle.resourceURL?.appendingPathComponent("public/biometric").path ?? ""
    }

    @objc public func isAvailable(_ call: CAPPluginCall) {
        let result = PMOpenCVBiometricEngine.isAvailable(in: modelDirectory)
        call.resolve(result)
    }

    @objc public func inspect(_ call: CAPPluginCall) {
        guard let image = call.getString("imageBase64") else {
            call.resolve(["status": "inconclusive", "reason": "Image data is required."])
            return
        }
        call.resolve(PMOpenCVBiometricEngine.inspect(image, modelDirectory: modelDirectory))
    }

    @objc public func enroll(_ call: CAPPluginCall) {
        guard let image = call.getString("imageBase64"),
              let accountId = call.getString("accountId") else {
            call.resolve(["status": "inconclusive", "reason": "Account and image data are required."])
            return
        }
        call.resolve(PMOpenCVBiometricEngine.enroll(image, accountId: accountId, modelDirectory: modelDirectory))
    }

    @objc public func verifySequence(_ call: CAPPluginCall) {
        guard let frames = call.getArray("framesBase64", String.self),
              let accountId = call.getString("accountId") else {
            call.resolve(["status": "inconclusive", "reason": "Account and three camera frames are required."])
            return
        }
        let threshold = call.getDouble("threshold") ?? 0
        let calibrated = call.getBool("thresholdCalibrated") ?? false
        call.resolve(PMOpenCVBiometricEngine.verify(frames, accountId: accountId, threshold: threshold, calibrated: calibrated, modelDirectory: modelDirectory))
    }

    @objc public func deleteEnrollment(_ call: CAPPluginCall) {
        guard let accountId = call.getString("accountId") else {
            call.resolve(["status": "inconclusive", "reason": "Account identifier is required."])
            return
        }
        call.resolve(PMOpenCVBiometricEngine.deleteEnrollment(accountId))
    }
}
