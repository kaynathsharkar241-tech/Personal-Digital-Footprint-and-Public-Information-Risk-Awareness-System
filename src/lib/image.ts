// Prepares photos in the browser before they are sent for face checks:
// rotates them upright, shrinks large phone photos and re-encodes everything
// as JPEG, so uploads stay well under the server's 3 MB limit and formats the
// browser can open (such as iPhone HEIC in Safari) still work.

const MAX_SIDE = 1600;
const JPEG_QUALITY = 0.92;

function drawToJpeg(source: CanvasImageSource, width: number, height: number, maxSide = MAX_SIDE): string {
  const scale = Math.min(1, maxSide / Math.max(width, height));
  const canvas = document.createElement('canvas');
  canvas.width = Math.round(width * scale);
  canvas.height = Math.round(height * scale);
  const ctx = canvas.getContext('2d');
  if (!ctx) throw new Error('Your browser could not process this photo.');
  ctx.drawImage(source, 0, 0, canvas.width, canvas.height);
  return canvas.toDataURL('image/jpeg', JPEG_QUALITY);
}

/** A still frame from a playing <video>, as a JPEG data URL, or null if no frame is available yet. */
export function captureVideoFrame(video: HTMLVideoElement, maxSide = MAX_SIDE): string | null {
  if (video.readyState < 2 || !video.videoWidth || !video.videoHeight) return null;
  return drawToJpeg(video, video.videoWidth, video.videoHeight, maxSide);
}

/** Reads a chosen photo file and returns an upright, resized JPEG data URL. */
export async function photoFileToJpeg(file: File, maxSide = MAX_SIDE): Promise<string> {
  if (file.size > 40 * 1024 * 1024) throw new Error('That photo is too large. Choose one under 40 MB.');
  try {
    const bitmap = await createImageBitmap(file, { imageOrientation: 'from-image' });
    try {
      return drawToJpeg(bitmap, bitmap.width, bitmap.height, maxSide);
    } finally {
      bitmap.close();
    }
  } catch {
    // Fallback for browsers without createImageBitmap support for this file.
    const url = URL.createObjectURL(file);
    try {
      const img = await new Promise<HTMLImageElement>((resolve, reject) => {
        const el = new Image();
        el.onload = () => resolve(el);
        el.onerror = () => reject(new Error('decode'));
        el.src = url;
      });
      return drawToJpeg(img, img.naturalWidth, img.naturalHeight, maxSide);
    } catch {
      throw new Error('This browser cannot open that photo. Use a JPEG or PNG, or take a selfie with the camera.');
    } finally {
      URL.revokeObjectURL(url);
    }
  }
}
