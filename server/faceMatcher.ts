import { spawn } from 'node:child_process';
import path from 'node:path';

export type FaceMatchResult =
  | {
      status: 'compared';
      cosineSimilarity: number;
      method: 'opencv_sface';
    }
  | {
      status: 'inconclusive';
      message: string;
    };

export type FaceSequenceMatchResult =
  | {
      status: 'compared';
      cosineSimilarities: [number, number, number];
      method: 'opencv_sface';
    }
  | {
      status: 'inconclusive';
      message: string;
    };

type MatcherResult = FaceMatchResult | FaceSequenceMatchResult;

const MAX_IMAGE_BASE64_LENGTH = 7_000_000;
const MAX_REQUEST_BYTES = 18_000_000;

function isValidImagePayload(value: string): boolean {
  return (
    value.length > 0 &&
    value.length <= MAX_IMAGE_BASE64_LENGTH &&
    /^[A-Za-z0-9+/]+={0,2}$/.test(value)
  );
}

function runFaceMatcher(payload: Record<string, unknown>): Promise<MatcherResult> {
  return new Promise((resolve) => {
    let settled = false;
    let timer: NodeJS.Timeout | undefined;
    let output = '';
    let stderrOutput = '';

    const finish = (result: MatcherResult) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      resolve(result);
    };

    const python =
      process.env.FACE_PYTHON_PATH ||
      path.resolve('.venv-face/bin/python');

    const script = path.resolve('python-ai/face_match_cli.py');
    const input = JSON.stringify(payload);

    if (Buffer.byteLength(input, 'utf8') > MAX_REQUEST_BYTES) {
      finish({
        status: 'inconclusive',
        message: 'Image data is too large for local facial comparison.',
      });
      return;
    }

    const child = spawn(python, [script], {
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    timer = setTimeout(() => {
      child.kill('SIGKILL');
      console.error('[biometric] SFace comparison timed out.');
      finish({
        status: 'inconclusive',
        message: 'Facial comparison timed out. Please retry.',
      });
    }, 45_000);

    child.stdout.on('data', (chunk) => {
      output += chunk.toString();
      if (output.length > 32_000) {
        child.kill('SIGKILL');
        finish({
          status: 'inconclusive',
          message: 'The facial comparison engine returned an invalid response.',
        });
      }
    });

    child.stderr.on('data', (chunk) => {
      if (stderrOutput.length < 4_000) {
        stderrOutput += chunk.toString().slice(0, 4_000 - stderrOutput.length);
      }
    });

    child.on('error', (error: NodeJS.ErrnoException) => {
      console.error(
        '[biometric] Could not start the SFace process:',
        error.code || error.name,
      );
      finish({
        status: 'inconclusive',
        message: 'The local facial comparison engine is unavailable.',
      });
    });

    child.stdin.on('error', (error: NodeJS.ErrnoException) => {
      console.error(
        '[biometric] Failed to send image data to SFace:',
        error.code || error.name,
      );
      child.kill();
      finish({
        status: 'inconclusive',
        message: 'The facial comparison request could not be processed.',
      });
    });

    child.on('close', (code) => {
      if (stderrOutput.trim()) {
        // stderr contains only engine diagnostics, never image bytes or embeddings.
        console.error('[biometric] SFace diagnostic:', stderrOutput.trim().slice(0, 2_000));
      }

      try {
        if (code !== 0) {
          throw new Error(`Python process exited with code ${code}`);
        }

        const result = JSON.parse(output) as Record<string, unknown>;

        if (result.status === 'compared' && result.method === 'opencv_sface') {
          if (
            typeof result.cosineSimilarity === 'number' &&
            Number.isFinite(result.cosineSimilarity) &&
            result.cosineSimilarity >= -1 &&
            result.cosineSimilarity <= 1
          ) {
            finish({
              status: 'compared',
              cosineSimilarity: result.cosineSimilarity,
              method: 'opencv_sface',
            });
            return;
          }

          if (
            Array.isArray(result.cosineSimilarities) &&
            result.cosineSimilarities.length === 3 &&
            result.cosineSimilarities.every(
              (score) =>
                typeof score === 'number' &&
                Number.isFinite(score) &&
                score >= -1 &&
                score <= 1,
            )
          ) {
            finish({
              status: 'compared',
              cosineSimilarities: result.cosineSimilarities as [number, number, number],
              method: 'opencv_sface',
            });
            return;
          }
        }

        finish({
          status: 'inconclusive',
          message:
            typeof result.message === 'string'
              ? result.message
              : 'Facial comparison could not be completed.',
        });
      } catch (error) {
        console.error(
          '[biometric] Invalid SFace response:',
          error instanceof Error ? error.message : 'unknown error',
        );
        finish({
          status: 'inconclusive',
          message: 'Facial comparison could not be completed. Please retry.',
        });
      }
    });

    child.stdin.end(input);
  });
}

export function compareEnrolledFace(
  enrolled: string,
  camera: string,
): Promise<FaceMatchResult> {
  if (!isValidImagePayload(enrolled) || !isValidImagePayload(camera)) {
    return Promise.resolve({
      status: 'inconclusive',
      message: 'Invalid image input for facial comparison.',
    });
  }

  return runFaceMatcher({ enrolled, camera }) as Promise<FaceMatchResult>;
}

export function compareEnrolledFaceSequence(
  enrolled: string,
  cameras: string[],
): Promise<FaceSequenceMatchResult> {
  if (
    !isValidImagePayload(enrolled) ||
    cameras.length !== 3 ||
    cameras.some((frame) => !isValidImagePayload(frame))
  ) {
    return Promise.resolve({
      status: 'inconclusive',
      message: 'Three valid camera frames are required for facial comparison.',
    });
  }

  return runFaceMatcher({ enrolled, cameras }) as Promise<FaceSequenceMatchResult>;
}

/**
 * Photo vault check: is the enrolled face anywhere in this photo? Unlike the
 * selfie and liveness checks, the photo may show several people and the face
 * may be small; the closest face decides the score.
 */
export function compareVaultPhoto(enrolled: string, photo: string): Promise<FaceMatchResult> {
  if (!isValidImagePayload(enrolled) || !isValidImagePayload(photo)) {
    return Promise.resolve({
      status: 'inconclusive',
      message: 'Invalid image input for facial comparison.',
    });
  }
  return runFaceMatcher({ mode: 'vault', enrolled, photo }) as Promise<FaceMatchResult>;
}
