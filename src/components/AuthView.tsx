import React, { useEffect, useRef, useState } from 'react';
import { Camera, CheckCircle2, KeyRound, Lock, Shield, Upload, UserCheck } from 'lucide-react';
import { apiRequest, authenticateWithPasskey, setSessionToken } from '../lib/api.ts';
import { captureVideoFrame, photoFileToJpeg } from '../lib/image.ts';
import type { UserState } from '../lib/types.ts';
import { deleteNativeBiometricEnrollment, enrollNativeBiometric, inspectNativeEnrollmentImage, isNativeBiometricPlatform } from '../lib/nativeBiometric.ts';

interface AuthViewProps {
  onAuthenticated: (user: UserState, recoveryCodes?: string[], previewVerifyToken?: string | null) => void;
}

export const AuthView: React.FC<AuthViewProps> = ({ onAuthenticated }) => {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [loginMethod, setLoginMethod] = useState<'password' | 'pin' | 'recovery'>('password');

  // Login fields
  const [loginEmail, setLoginEmail] = useState('');
  const [loginSecret, setLoginSecret] = useState('');

  // Register fields
  const [fullName, setFullName] = useState('');
  const [regEmail, setRegEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [consent, setConsent] = useState(false);
  const [aiConsent, setAiConsent] = useState(false);
  const [selfieDataUrl, setSelfieDataUrl] = useState('');
  // Set when sign-up is waiting for the code emailed to this address.
  const [pendingEmail, setPendingEmail] = useState<string | null>(null);
  const [pendingMessage, setPendingMessage] = useState('');
  const [signupCode, setSignupCode] = useState('');

  // Camera state
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const [cameraActive, setCameraActive] = useState(false);
  const [cameraStatus, setCameraStatus] = useState('Start camera or upload a clear selfie photo.');

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [googleStatus, setGoogleStatus] = useState<{ configured: boolean } | null>(
    null
  );

  const stopCamera = () => {
    streamRef.current?.getTracks().forEach((t) => t.stop());
    streamRef.current = null;
    setCameraActive(false);
  };

  useEffect(() => {
    apiRequest<{ configured: boolean }>('/api/auth/google/status')
      .then((res) => setGoogleStatus(res))
      .catch(() => setGoogleStatus({ configured: false }));

    const onMessage = (event: MessageEvent) => {
      if (event.origin !== window.location.origin) return;
      const data = event.data as
        | { type?: string; ok?: boolean; token?: string; user?: UserState; error?: string }
        | undefined;
      if (!data || data.type !== 'pm_google_auth') return;
      setLoading(false);
      if (!data.ok || !data.token || !data.user) {
        setError(data.error || 'Google sign-in failed.');
        return;
      }
      setSessionToken(data.token);
      onAuthenticated(data.user);
    };
    window.addEventListener('message', onMessage);
    return () => {
      stopCamera();
      window.removeEventListener('message', onMessage);
    };
  }, [onAuthenticated]);

  const startCamera = async () => {
    setError(null);
    if (!navigator.mediaDevices?.getUserMedia) {
      setCameraStatus('Camera API unavailable here. Use the photo upload option below.');
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        // A higher resolution keeps the face large enough for the face check.
        video: { facingMode: 'user', width: { ideal: 1280 }, height: { ideal: 720 } },
        audio: false,
      });
      streamRef.current?.getTracks().forEach((t) => t.stop());
      streamRef.current = stream;
      // The <video> element only exists once cameraActive is true; the effect
      // below attaches the stream after it renders.
      setCameraActive(true);
      setCameraStatus('Camera on. Look straight at it, fill most of the frame with your face, then capture.');
    } catch {
      setCameraStatus('Camera access denied or unavailable. You can upload a JPEG/PNG selfie instead.');
    }
  };

  useEffect(() => {
    const video = videoRef.current;
    if (!cameraActive || !video || !streamRef.current) return;
    video.srcObject = streamRef.current;
    video.play().catch(() => {
      setCameraStatus('Press Capture Selfie once the picture appears.');
    });
  }, [cameraActive]);

  const captureSelfie = () => {
    const video = videoRef.current;
    const dataUrl = video ? captureVideoFrame(video) : null;
    if (!dataUrl) {
      setCameraStatus('The camera is still starting. Wait for the picture to appear, then try again.');
      return;
    }
    setSelfieDataUrl(dataUrl);
    stopCamera();
    setCameraStatus('Selfie captured.');
  };

  const handleUploadSelfie = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    setError(null);
    try {
      const url = await photoFileToJpeg(file);
      setSelfieDataUrl(url);
      stopCamera();
      setCameraStatus(`Using ${file.name} as your selfie.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not read that photo.');
    }
  };

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await apiRequest<{ token: string; user: UserState }>('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({
          email: loginEmail,
          method: loginMethod,
          secret: loginSecret,
        }),
      });
      setSessionToken(res.token);
      onAuthenticated(res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign-in failed.');
    } finally {
      setLoading(false);
    }
  };

  const handlePasskeySignIn = async () => {
    if (!loginEmail.trim()) {
      setError('Enter your registered email address before using a passkey.');
      return;
    }
    setError(null);
    setLoading(true);
    try {
      const res = (await authenticateWithPasskey(loginEmail.trim().toLowerCase())) as {
        token: string;
        user: UserState;
      };
      setSessionToken(res.token);
      onAuthenticated(res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Passkey authentication failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleGoogleSignIn = async () => {
    setError(null);
    setLoading(true);
    try {
      const res = await apiRequest<{ url: string }>('/api/auth/google/url?mode=login');
      const popup = window.open(res.url, 'pm_google_auth', 'width=520,height=640');
      if (!popup) {
        setLoading(false);
        setError('Popup window was blocked by the browser. Allow popups to use Google Sign-In.');
      }
    } catch (err) {
      setLoading(false);
      setError(err instanceof Error ? err.message : 'Google Sign-In unavailable.');
    }
  };

  const handleConfirmSignup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pendingEmail) return;
    setError(null);
    if (!/^\d{6}$/.test(signupCode.trim())) {
      setError('Enter the six-digit code from your email.');
      return;
    }
    setLoading(true);
    try {
      const res = await apiRequest<{ token: string; user: UserState; recoveryCodes: string[] }>(
        '/api/auth/register/confirm',
        { method: 'POST', body: JSON.stringify({ email: pendingEmail, code: signupCode.trim() }) }
      );
      setSessionToken(res.token);
      setPendingEmail(null);
      onAuthenticated(res.user, res.recoveryCodes, null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not confirm the code.');
    } finally {
      setLoading(false);
    }
  };

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (password.length < 12) {
      setError('Password must be at least 12 characters.');
      return;
    }
    if (password !== confirmPassword) {
      setError('Password and confirmation do not match.');
      return;
    }
    if (!selfieDataUrl) {
      setError('Capture or upload an enrollment selfie.');
      return;
    }
    if (!consent) {
      setError('Biometric enrollment consent is required.');
      return;
    }

    setLoading(true);
    let nativeTemplateCreated = false;
    const nativePlatform = isNativeBiometricPlatform();
    try {
      if (nativePlatform) {
        const localInspection = await inspectNativeEnrollmentImage(selfieDataUrl);
        if (localInspection.status !== 'passed') {
          throw new Error(localInspection.reason || 'On-device YuNet/SFace could not validate this enrollment image.');
        }
        const localEnrollment = await enrollNativeBiometric(regEmail, selfieDataUrl);
        if (localEnrollment.status !== 'enrolled') {
          throw new Error(localEnrollment.status === 'already_enrolled'
            ? 'A device-local template already exists for this account. Sign in and manage the existing device template before registering again.'
            : (localEnrollment.reason || 'Could not create the on-device biometric template.'));
        }
        nativeTemplateCreated = true;
      }

      const res = await apiRequest<
        | { pending: true; email: string; message: string }
        | { pending?: undefined; token: string; user: UserState; recoveryCodes: string[]; previewVerificationToken?: string | null }
      >('/api/auth/register', {
        method: 'POST',
        body: JSON.stringify({
          fullName,
          email: regEmail,
          password,
          biometricConsent: consent,
          aiBiometricConsent: aiConsent,
          selfieDataUrl,
        }),
      });
      if (res.pending) {
        // The account is created once the emailed code is confirmed.
        stopCamera();
        setPendingEmail(res.email);
        setPendingMessage(res.message);
        setSignupCode('');
        return;
      }
      setSessionToken(res.token);
      onAuthenticated(res.user, res.recoveryCodes, res.previewVerificationToken ?? null);
    } catch (err) {
      if (nativeTemplateCreated) {
        try {
          await deleteNativeBiometricEnrollment(regEmail);
        } catch {
          // A failed account registration must not be treated as a successful local enrollment.
        }
      }
      setError(err instanceof Error ? err.message : 'Registration failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 flex flex-col">
      <header className="border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-6 py-4">
        <div className="max-w-6xl mx-auto flex items-center justify-between gap-8">
          <div className="flex items-center gap-2.5 whitespace-nowrap shrink-0">
            <Shield className="w-5 h-5 text-[#15395A] dark:text-sky-400" />
            <span className="font-display text-lg font-bold tracking-tight">Privacy Monitor</span>
          </div>
        </div>
      </header>

      <main className="flex-1 max-w-6xl w-full mx-auto px-6 py-10 grid grid-cols-1 lg:grid-cols-12 gap-10 items-start">
        <section className="lg:col-span-5 space-y-6 pt-2">
          <div>
            <p className="text-xs font-medium uppercase tracking-wider text-[#15395A] dark:text-sky-400">
              Personal Digital Footprint &amp; Risk Awareness
            </p>
            <h1 className="mt-2 text-3xl sm:text-4xl font-bold tracking-tight text-slate-900 dark:text-slate-50 text-balance">
              See what is public about you before it is misused.
            </h1>
            <p className="mt-4 text-base text-slate-600 dark:text-slate-300 leading-relaxed">
              Privacy Monitor brings identifier scanning, weighted exposure scoring, AI-assisted plain-language risk explanations, response playbooks, and encrypted case evidence into one self-service progressive web app.
            </p>
          </div>

          <div className="border-t border-slate-200 dark:border-slate-800 pt-6 space-y-4">
            <div className="flex items-start gap-3">
              <UserCheck className="w-4 h-4 mt-1 text-[#15395A] dark:text-sky-400 shrink-0" />
              <div>
                <h2 className="text-sm font-semibold">Identity-gated monitoring</h2>
                <p className="text-sm text-slate-600 dark:text-slate-400">
                  Enrollment selfies and uploaded photos are encrypted at rest with AES-256-GCM; live web scans require verified ownership.
                </p>
              </div>
            </div>
            <div className="flex items-start gap-3">
              <KeyRound className="w-4 h-4 mt-1 text-[#15395A] dark:text-sky-400 shrink-0" />
              <div>
                <h2 className="text-sm font-semibold">Passkeys, fallback PIN &amp; recovery codes</h2>
                <p className="text-sm text-slate-600 dark:text-slate-400">
                  Register a WebAuthn passkey, configure a salted fallback PIN, and keep single-use recovery codes for account access.
                </p>
              </div>
            </div>
            <div className="flex items-start gap-3">
              <Lock className="w-4 h-4 mt-1 text-[#15395A] dark:text-sky-400 shrink-0" />
              <div>
                <h2 className="text-sm font-semibold">Real results from public sources, nothing made up</h2>
                <p className="text-sm text-slate-600 dark:text-slate-400">
                  Every scan uses real public information after your authorization. If a search is incomplete, missing results are never treated as proof that no exposure exists.
                </p>
              </div>
            </div>
          </div>
        </section>

        <section className="lg:col-span-7 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 sm:p-8">
          <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg w-fit mb-6">
            <button
              type="button"
              onClick={() => {
                setMode('login');
                setError(null);
                setPendingEmail(null);
                stopCamera();
              }}
              className={`px-4 py-1.5 text-sm font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                mode === 'login'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm'
                  : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('register');
                setError(null);
              }}
              className={`px-4 py-1.5 text-sm font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                mode === 'register'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm'
                  : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              Create Account
            </button>
          </div>

          {error && (
            <div
              role="alert"
              className="mb-5 rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/40 px-4 py-3 text-sm text-red-800 dark:text-red-200"
            >
              {error}
            </div>
          )}

          {mode === 'login' ? (
            <form onSubmit={handleLogin} className="space-y-5">
              <div>
                <label htmlFor="login-email" className="block text-sm font-medium mb-1.5">
                  Email address
                </label>
                <input
                  id="login-email"
                  type="email"
                  required
                  value={loginEmail}
                  onChange={(e) => setLoginEmail(e.target.value)}
                  placeholder="you@example.com"
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2.5 text-sm focus:outline-none focus:ring-2 focus:ring-[#15395A] dark:focus:ring-sky-500"
                />
              </div>

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <span className="text-sm font-medium">Authentication method</span>
                  <div className="flex items-center gap-1 p-0.5 bg-slate-100 dark:bg-slate-800 rounded-md">
                    {(['password', 'pin', 'recovery'] as const).map((m) => (
                      <button
                        key={m}
                        type="button"
                        onClick={() => {
                          setLoginMethod(m);
                          setLoginSecret('');
                        }}
                        className={`px-2.5 py-1 text-xs font-medium rounded transition-colors cursor-pointer ${
                          loginMethod === m
                            ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm'
                            : 'text-slate-600 dark:text-slate-400'
                        }`}
                      >
                        {m === 'password' ? 'Password' : m === 'pin' ? 'Fallback PIN' : 'Recovery Code'}
                      </button>
                    ))}
                  </div>
                </div>
                <input
                  type={loginMethod === 'recovery' ? 'text' : 'password'}
                  required
                  value={loginSecret}
                  onChange={(e) => setLoginSecret(e.target.value)}
                  placeholder={
                    loginMethod === 'password'
                      ? 'Enter your password'
                      : loginMethod === 'pin'
                      ? '4–8 digit fallback PIN'
                      : 'PM-XXXX-XXXX-XXXX-XXXX-XXXX'
                  }
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2.5 text-sm font-mono focus:outline-none focus:ring-2 focus:ring-[#15395A] dark:focus:ring-sky-500"
                />
              </div>

              <div className="flex flex-wrap items-center gap-3 pt-1">
                <button
                  type="submit"
                  disabled={loading}
                  className="px-5 py-2.5 rounded-lg bg-[#15395A] hover:bg-[#102d47] text-white text-sm font-medium transition-colors disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  {loading ? 'Signing in...' : 'Sign In'}
                </button>
                <button
                  type="button"
                  disabled={loading}
                  onClick={handlePasskeySignIn}
                  className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-sm font-medium transition-colors disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <KeyRound className="w-4 h-4" />
                  Sign In with Passkey
                </button>
              </div>

              {googleStatus?.configured && (
                <div className="pt-4 border-t border-slate-100 dark:border-slate-800">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <span className="text-xs font-medium text-slate-600 dark:text-slate-400">
                      Optional Google sign-in
                    </span>
                    <button
                      type="button"
                      disabled={loading}
                      onClick={handleGoogleSignIn}
                      className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium transition-colors disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      Sign In with Google
                    </button>
                  </div>
                </div>
              )}
            </form>
          ) : pendingEmail ? (
            <form onSubmit={handleConfirmSignup} className="space-y-4">
              <div className="rounded-lg border border-sky-200 bg-sky-50 dark:border-sky-900 dark:bg-sky-950/40 p-4 text-sm">
                <p className="font-medium">Check your email</p>
                <p className="mt-1 text-slate-600 dark:text-slate-300">{pendingMessage}</p>
                <p className="mt-2 text-xs text-slate-500">Sent to {pendingEmail}. The code expires in 15 minutes.</p>
              </div>
              <div>
                <label htmlFor="signup-code" className="block text-sm font-medium mb-1">
                  Six-digit code
                </label>
                <input
                  id="signup-code"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  maxLength={6}
                  required
                  value={signupCode}
                  onChange={(e) => setSignupCode(e.target.value.replace(/\D/g, ''))}
                  placeholder="123456"
                  className="w-40 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2 text-lg tracking-[0.4em] focus:outline-none focus:ring-2 focus:ring-[#15395A]"
                />
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <button
                  type="submit"
                  disabled={loading}
                  className="px-6 py-2.5 rounded-lg bg-[#15395A] hover:bg-[#102d47] text-white text-sm font-medium transition-colors disabled:opacity-50 cursor-pointer"
                >
                  {loading ? 'Confirming...' : 'Confirm & Create Account'}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setPendingEmail(null);
                    setError(null);
                  }}
                  className="text-sm text-slate-600 dark:text-slate-300 underline cursor-pointer"
                >
                  Back to sign-up (to get a new code)
                </button>
              </div>
            </form>
          ) : (
            <form onSubmit={handleRegister} className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label htmlFor="reg-name" className="block text-sm font-medium mb-1">
                    Full name
                  </label>
                  <input
                    id="reg-name"
                    type="text"
                    required
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Alex Rahman"
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-[#15395A]"
                  />
                </div>
                <div>
                  <label htmlFor="reg-email" className="block text-sm font-medium mb-1">
                    Email address
                  </label>
                  <input
                    id="reg-email"
                    type="email"
                    required
                    value={regEmail}
                    onChange={(e) => setRegEmail(e.target.value)}
                    placeholder="alex@example.com"
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-[#15395A]"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label htmlFor="reg-pass" className="block text-sm font-medium mb-1">
                    Password (12+ chars)
                  </label>
                  <input
                    id="reg-pass"
                    type="password"
                    required
                    minLength={12}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Minimum 12 characters"
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-[#15395A]"
                  />
                </div>
                <div>
                  <label htmlFor="reg-confirm" className="block text-sm font-medium mb-1">
                    Confirm password
                  </label>
                  <input
                    id="reg-confirm"
                    type="password"
                    required
                    minLength={12}
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    placeholder="Repeat password"
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-[#15395A]"
                  />
                </div>
              </div>

              <div className="border border-slate-200 dark:border-slate-800 rounded-lg p-4 space-y-3 bg-slate-50/70 dark:bg-slate-950/60">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h3 className="text-sm font-semibold">Enrollment Selfie (Encrypted at Rest)</h3>
                    <p className="text-xs text-slate-500 dark:text-slate-400">{cameraStatus}</p>
                  </div>
                  <div className="flex items-center gap-2">
                    {!cameraActive ? (
                      <button
                        type="button"
                        onClick={startCamera}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs font-medium hover:bg-slate-50 cursor-pointer"
                      >
                        <Camera className="w-3.5 h-3.5" />
                        Start Camera
                      </button>
                    ) : (
                      <button
                        type="button"
                        onClick={captureSelfie}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-[#15395A] text-white text-xs font-medium cursor-pointer"
                      >
                        <Camera className="w-3.5 h-3.5" />
                        Capture Selfie
                      </button>
                    )}
                    <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs font-medium hover:bg-slate-50 cursor-pointer">
                      <Upload className="w-3.5 h-3.5" />
                      Upload Photo
                      <input
                        type="file"
                        accept="image/jpeg,image/png,image/webp,image/heic,image/heif"
                        onChange={handleUploadSelfie}
                        className="sr-only"
                      />
                    </label>
                  </div>
                </div>

                {cameraActive && (
                  <video
                    ref={videoRef}
                    autoPlay
                    playsInline
                    muted
                    className="w-full max-h-56 rounded-lg bg-slate-900 object-cover"
                  />
                )}

                {selfieDataUrl && (
                  <div className="flex items-center gap-3">
                    <img
                      src={selfieDataUrl}
                      alt="Captured enrollment selfie"
                      className="w-20 h-20 rounded-lg object-cover border border-slate-200 dark:border-slate-700"
                    />
                    <div className="text-xs text-emerald-700 dark:text-emerald-400 flex items-center gap-1.5 font-medium">
                      <CheckCircle2 className="w-4 h-4" />
                      <span>Selfie ready for encrypted enrollment</span>
                    </div>
                  </div>
                )}
              </div>

              <label className="flex items-start gap-2.5 text-xs text-slate-600 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={consent}
                  onChange={(e) => setConsent(e.target.checked)}
                  className="mt-0.5 rounded border-slate-300"
                />
                <span>
                  I consent to storing this encrypted reference photo locally for identity verification and monitoring photo comparison. I understand I can delete my account and all encrypted data at any time.
                </span>
              </label>

              <label className="flex items-start gap-2.5 text-xs text-slate-600 dark:text-slate-300 cursor-pointer rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 p-3">
                <input
                  type="checkbox"
                  checked={aiConsent}
                  onChange={(e) => setAiConsent(e.target.checked)}
                  className="mt-0.5 rounded border-slate-300"
                />
                <span>
                  <strong>Optional third-party AI visual screening:</strong> Allow sending my enrollment selfie and monitoring/sequence photos to the external Google Gemini API for automated 1:1 facial similarity comparison. If unchecked, images remain encrypted at rest and are processed by the app's local YuNet/SFace biometric engine when automatic verification is performed.
                </span>
              </label>

              <button
                type="submit"
                disabled={loading}
                className="w-full sm:w-auto px-6 py-2.5 rounded-lg bg-[#15395A] hover:bg-[#102d47] text-white text-sm font-medium transition-colors disabled:opacity-50 cursor-pointer"
              >
                {loading ? 'Creating account...' : 'Create Account & Generate Recovery Codes'}
              </button>
            </form>
          )}
        </section>
      </main>
    </div>
  );
};
