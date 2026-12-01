package org.privacymonitor.nativebiometric;

import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.util.Base64;

import com.getcapacitor.JSArray;
import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;

import org.opencv.android.OpenCVLoader;
import org.opencv.android.Utils;
import org.opencv.core.Core;
import org.opencv.core.CvType;
import org.opencv.core.Mat;
import org.opencv.core.MatOfDouble;
import org.opencv.core.Scalar;
import org.opencv.core.Size;
import org.opencv.imgproc.Imgproc;
import org.opencv.objdetect.FaceDetectorYN;
import org.opencv.objdetect.FaceRecognizerSF;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

@CapacitorPlugin(name = "NativeBiometric")
public class NativeBiometricPlugin extends Plugin {
    private static final String KEY_ALIAS = "privacy-monitor-native-face-template-v1";
    private static final int MAX_IMAGE_BYTES = 5 * 1024 * 1024;
    private static final String YUNET = "face_detection_yunet_2023mar.onnx";
    private static final String SFACE = "face_recognition_sface_2021dec.onnx";
    private static final String YUNET_SHA256 = "8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4";
    private static final String SFACE_SHA256 = "0ba9fbfa01b5270c96627c4ef784da859931e02f04419c829e83484087c34e79";

    private FaceDetectorYN detector;
    private FaceRecognizerSF recognizer;
    private File modelDirectory;

    private static final class FaceData {
        final float[] feature;
        final double yawProxy;
        final double brightness;
        final double sharpness;
        FaceData(float[] feature, double yawProxy, double brightness, double sharpness) {
            this.feature = feature;
            this.yawProxy = yawProxy;
            this.brightness = brightness;
            this.sharpness = sharpness;
        }
    }

    @PluginMethod
    public void isAvailable(PluginCall call) {
        try {
            ensureEngine();
            JSObject result = new JSObject();
            result.put("status", "available");
            result.put("available", true);
            result.put("method", "opencv_yunet_sface_native");
            call.resolve(result);
        } catch (Exception ex) {
            JSObject result = new JSObject();
            result.put("status", "unavailable");
            result.put("available", false);
            result.put("reason", safeMessage(ex));
            call.resolve(result);
        }
    }

    @PluginMethod
    public void inspect(PluginCall call) {
        try {
            FaceData data = analyze(requiredString(call, "imageBase64"));
            JSObject result = new JSObject();
            result.put("status", "passed");
            result.put("faceCount", 1);
            result.put("brightness", data.brightness);
            result.put("sharpness", data.sharpness);
            result.put("method", "opencv_yunet_sface_native");
            call.resolve(result);
        } catch (FaceRejected ex) {
            JSObject result = new JSObject();
            result.put("status", "failed");
            result.put("reason", ex.getMessage());
            call.resolve(result);
        } catch (Exception ex) {
            JSObject result = new JSObject();
            result.put("status", "inconclusive");
            result.put("reason", safeMessage(ex));
            call.resolve(result);
        }
    }

    @PluginMethod
    public void enroll(PluginCall call) {
        try {
            String accountId = requiredAccountId(call);
            FaceData face = analyze(requiredString(call, "imageBase64"));
            File file = templateFile(accountId);
            if (file.exists()) {
                JSObject result = new JSObject();
                result.put("status", "already_enrolled");
                result.put("message", "A local biometric template already exists on this device. It was not overwritten.");
                call.resolve(result);
                return;
            }
            byte[] raw = floatsToBytes(face.feature);
            writeEncryptedTemplate(file, raw);
            JSObject result = new JSObject();
            result.put("status", "enrolled");
            result.put("method", "opencv_sface_native");
            result.put("message", "A derived face template was encrypted and stored in Android app-private storage. The source image was not stored by this plugin.");
            call.resolve(result);
        } catch (FaceRejected ex) {
            JSObject result = new JSObject();
            result.put("status", "failed");
            result.put("reason", ex.getMessage());
            call.resolve(result);
        } catch (Exception ex) {
            JSObject result = new JSObject();
            result.put("status", "inconclusive");
            result.put("reason", safeMessage(ex));
            call.resolve(result);
        }
    }

    @PluginMethod
    public void verifySequence(PluginCall call) {
        try {
            String accountId = requiredAccountId(call);
            double threshold = call.getDouble("threshold", 0.0);
            boolean calibrated = call.getBoolean("thresholdCalibrated", false);
            if (!calibrated || !Double.isFinite(threshold) || threshold <= 0 || threshold >= 1) {
                throw new IllegalArgumentException("A validated, calibrated SFace threshold is required for local comparison.");
            }

            File template = templateFile(accountId);
            if (!template.exists()) {
                JSObject result = new JSObject();
                result.put("status", "not_enrolled");
                result.put("reason", "No on-device enrollment template exists for this account.");
                call.resolve(result);
                return;
            }

            JSArray frames = call.getArray("framesBase64");
            if (frames == null || frames.length() != 3) {
                throw new IllegalArgumentException("Exactly three camera frames are required.");
            }

            float[] enrolled = bytesToFloats(readEncryptedTemplate(template));
            List<FaceData> data = new ArrayList<>();
            for (int i = 0; i < 3; i++) data.add(analyze(frames.getString(i)));

            boolean movement = Math.abs(data.get(1).yawProxy - data.get(0).yawProxy) >= 0.025
                && Math.abs(data.get(2).yawProxy - data.get(0).yawProxy) <= 0.04;

            List<Double> similarities = new ArrayList<>();
            boolean allMatch = true;
            for (FaceData frame : data) {
                double similarity = cosine(enrolled, frame.feature);
                similarities.add(similarity);
                if (similarity < threshold) allMatch = false;
            }

            JSObject result = new JSObject();
            result.put("similarities", new org.json.JSONArray(similarities));
            result.put("movementObserved", movement);
            result.put("method", "opencv_sface_native");
            result.put("livenessNotice", "Three-frame head-movement heuristic only; this is not certified anti-spoofing or proof of physical presence.");
            if (!movement) {
                result.put("status", "inconclusive");
                result.put("reason", "The requested head-turn and return movement was not detected clearly. Please try again.");
            } else if (!allMatch) {
                result.put("status", "not_matched");
                result.put("reason", "One or more camera frames did not meet the calibrated similarity threshold.");
            } else {
                result.put("status", "verified_local");
                result.put("reason", "On-device SFace comparison passed. This result is local to this device and is not a server authorization.");
            }
            call.resolve(result);
        } catch (FaceRejected ex) {
            JSObject result = new JSObject();
            result.put("status", "failed");
            result.put("reason", ex.getMessage());
            call.resolve(result);
        } catch (Exception ex) {
            JSObject result = new JSObject();
            result.put("status", "inconclusive");
            result.put("reason", safeMessage(ex));
            call.resolve(result);
        }
    }

    @PluginMethod
    public void deleteEnrollment(PluginCall call) {
        try {
            File file = templateFile(requiredAccountId(call));
            boolean deleted = !file.exists() || file.delete();
            JSObject result = new JSObject();
            result.put("status", deleted ? "passed" : "inconclusive");
            result.put("message", deleted ? "On-device biometric template deleted." : "Could not delete the local template.");
            call.resolve(result);
        } catch (Exception ex) {
            JSObject result = new JSObject();
            result.put("status", "inconclusive");
            result.put("reason", safeMessage(ex));
            call.resolve(result);
        }
    }

    private synchronized void ensureEngine() throws Exception {
        if (detector != null && recognizer != null) return;
        if (!OpenCVLoader.initLocal()) throw new IllegalStateException("OpenCV native runtime failed to initialize.");
        modelDirectory = new File(getContext().getFilesDir(), "privacy-monitor-models");
        if (!modelDirectory.exists() && !modelDirectory.mkdirs()) throw new IllegalStateException("Cannot create private model directory.");
        File yunet = copyPackagedModel(YUNET);
        File sface = copyPackagedModel(SFACE);
        if (!YUNET_SHA256.equals(sha256File(yunet)) || !SFACE_SHA256.equals(sha256File(sface))) {
            throw new IllegalStateException("Packaged biometric model checksum validation failed.");
        }
        detector = FaceDetectorYN.create(yunet.getAbsolutePath(), "", new Size(320, 320), 0.85f, 0.3f, 5000);
        recognizer = FaceRecognizerSF.create(sface.getAbsolutePath(), "");
        if (detector == null || recognizer == null) throw new IllegalStateException("YuNet or SFace model could not be loaded.");
    }

    private File copyPackagedModel(String name) throws Exception {
        File target = new File(modelDirectory, name);
        if (target.exists() && target.length() > 1000) return target;
        try (InputStream in = getContext().getAssets().open("public/biometric/" + name);
             FileOutputStream out = new FileOutputStream(target)) {
            byte[] buffer = new byte[1024 * 1024];
            int read;
            while ((read = in.read(buffer)) != -1) out.write(buffer, 0, read);
        }
        if (target.length() < 1000) throw new IllegalStateException("Packaged model asset is missing or incomplete: " + name);
        return target;
    }

    private FaceData analyze(String encoded) throws Exception {
        ensureEngine();
        byte[] bytes = decodeBase64(encoded);
        BitmapFactory.Options options = new BitmapFactory.Options();
        options.inJustDecodeBounds = true;
        BitmapFactory.decodeByteArray(bytes, 0, bytes.length, options);
        if (options.outWidth <= 0 || options.outHeight <= 0 || (long) options.outWidth * options.outHeight > 16000000L) {
            throw new FaceRejected("Image dimensions are invalid or too large.");
        }
        Bitmap bitmap = BitmapFactory.decodeByteArray(bytes, 0, bytes.length);
        if (bitmap == null) throw new FaceRejected("Image could not be decoded.");
        Mat rgba = new Mat();
        Mat bgr = new Mat();
        Mat gray = new Mat();
        Mat laplacian = new Mat();
        MatOfDouble mean = new MatOfDouble();
        MatOfDouble stddev = new MatOfDouble();
        Mat faces = new Mat();
        Mat aligned = new Mat();
        Mat feature = new Mat();
        try {
            Utils.bitmapToMat(bitmap, rgba);
            Imgproc.cvtColor(rgba, bgr, Imgproc.COLOR_RGBA2BGR);
            int maxDim = Math.max(bgr.cols(), bgr.rows());
            if (maxDim > 1280) {
                double scale = 1280.0 / maxDim;
                Imgproc.resize(bgr, bgr, new Size(Math.round(bgr.cols() * scale), Math.round(bgr.rows() * scale)));
            }
            Imgproc.cvtColor(bgr, gray, Imgproc.COLOR_BGR2GRAY);
            double brightness = Core.mean(gray).val[0];
            Imgproc.Laplacian(gray, laplacian, CvType.CV_64F);
            Core.meanStdDev(laplacian, mean, stddev);
            double sharpness = Math.pow(stddev.toArray()[0], 2);
            if (brightness < 40 || brightness > 225) throw new FaceRejected("Improve the image lighting.");
            if (sharpness < 35) throw new FaceRejected("Image is too blurry.");

            detector.setInputSize(new Size(bgr.cols(), bgr.rows()));
            detector.detect(bgr, faces);
            if (faces.rows() != 1) throw new FaceRejected("Exactly one visible face is required.");
            float[] row = new float[15];
            faces.get(0, 0, row);
            if (Math.min(row[2], row[3]) < 100) throw new FaceRejected("Move closer to the camera.");
            recognizer.alignCrop(bgr, faces.row(0), aligned);
            recognizer.feature(aligned, feature);
            float[] vector = new float[(int) feature.total()];
            feature.get(0, 0, vector);
            if (vector.length != 128) throw new IllegalStateException("Unexpected SFace feature dimensions.");
            double eyeMid = (row[4] + row[6]) / 2.0;
            double yaw = (row[8] - eyeMid) / Math.max(1.0, row[2]);
            return new FaceData(vector, yaw, brightness, sharpness);
        } finally {
            bitmap.recycle();
            rgba.release(); bgr.release(); gray.release(); laplacian.release();
            mean.release(); stddev.release(); faces.release(); aligned.release(); feature.release();
        }
    }

    private byte[] decodeBase64(String value) {
        if (value == null) throw new IllegalArgumentException("Image data is required.");
        int comma = value.indexOf(',');
        String payload = comma >= 0 ? value.substring(comma + 1) : value;
        byte[] decoded = Base64.decode(payload, Base64.DEFAULT);
        if (decoded.length == 0 || decoded.length > MAX_IMAGE_BYTES) throw new IllegalArgumentException("Image size is invalid.");
        return decoded;
    }

    private String requiredString(PluginCall call, String name) {
        String value = call.getString(name);
        if (value == null || value.isEmpty()) throw new IllegalArgumentException(name + " is required.");
        return value;
    }

    private String requiredAccountId(PluginCall call) {
        String id = requiredString(call, "accountId").trim();
        if (id.length() > 256) throw new IllegalArgumentException("Account identifier is too long.");
        return id;
    }

    private File templateFile(String accountId) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        String key = bytesToHex(digest.digest(accountId.getBytes(StandardCharsets.UTF_8)));
        File dir = new File(getContext().getNoBackupFilesDir(), "biometric-templates");
        if (!dir.exists() && !dir.mkdirs()) throw new IllegalStateException("Cannot create private template directory.");
        return new File(dir, key + ".enc");
    }

    private SecretKey getOrCreateKey() throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        if (store.containsAlias(KEY_ALIAS)) return (SecretKey) store.getKey(KEY_ALIAS, null);
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
            .build());
        return generator.generateKey();
    }

    private void writeEncryptedTemplate(File file, byte[] plain) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey());
        byte[] encrypted = cipher.doFinal(plain);
        try (FileOutputStream out = new FileOutputStream(file)) {
            out.write(cipher.getIV());
            out.write(encrypted);
        }
    }

    private byte[] readEncryptedTemplate(File file) throws Exception {
        byte[] packed = new byte[(int) file.length()];
        try (FileInputStream in = new FileInputStream(file)) {
            int offset = 0, n;
            while (offset < packed.length && (n = in.read(packed, offset, packed.length - offset)) > 0) offset += n;
        }
        if (packed.length < 29) throw new IllegalStateException("Stored biometric template is corrupt.");
        byte[] iv = new byte[12];
        System.arraycopy(packed, 0, iv, 0, 12);
        byte[] encrypted = new byte[packed.length - 12];
        System.arraycopy(packed, 12, encrypted, 0, encrypted.length);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), new GCMParameterSpec(128, iv));
        return cipher.doFinal(encrypted);
    }

    private byte[] floatsToBytes(float[] values) {
        ByteBuffer buffer = ByteBuffer.allocate(values.length * 4).order(ByteOrder.LITTLE_ENDIAN);
        for (float value : values) buffer.putFloat(value);
        return buffer.array();
    }

    private float[] bytesToFloats(byte[] bytes) {
        if (bytes.length != 128 * 4) throw new IllegalStateException("Stored SFace template has an invalid length.");
        ByteBuffer buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        float[] values = new float[128];
        for (int i = 0; i < values.length; i++) values[i] = buffer.getFloat();
        return values;
    }

    private double cosine(float[] a, float[] b) {
        if (a.length != b.length || a.length == 0) throw new IllegalArgumentException("Feature vector mismatch.");
        double dot = 0, aa = 0, bb = 0;
        for (int i = 0; i < a.length; i++) {
            dot += a[i] * b[i]; aa += a[i] * a[i]; bb += b[i] * b[i];
        }
        return dot / (Math.sqrt(aa) * Math.sqrt(bb));
    }

    private String sha256File(File file) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (InputStream in = new FileInputStream(file)) {
            byte[] buffer = new byte[1024 * 1024];
            int read;
            while ((read = in.read(buffer)) != -1) digest.update(buffer, 0, read);
        }
        return bytesToHex(digest.digest());
    }

    private String bytesToHex(byte[] bytes) {
        StringBuilder out = new StringBuilder();
        for (byte b : bytes) out.append(String.format("%02x", b));
        return out.toString();
    }

    private String safeMessage(Exception ex) {
        String message = ex.getMessage();
        return message == null || message.isEmpty() ? "Native biometric processing is unavailable." : message;
    }

    private static class FaceRejected extends Exception {
        FaceRejected(String message) { super(message); }
    }
}
