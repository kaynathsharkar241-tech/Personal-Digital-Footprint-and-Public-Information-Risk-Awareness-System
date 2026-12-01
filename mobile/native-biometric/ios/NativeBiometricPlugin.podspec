Pod::Spec.new do |s|
  s.name = 'NativeBiometricPlugin'
  s.version = '1.0.0'
  s.summary = 'On-device YuNet and SFace biometric processing for Privacy Monitor.'
  s.license = { :type => 'MIT' }
  s.author = 'Privacy Monitor'
  s.homepage = 'https://opencv.org/'
  s.source = { :path => '.' }
  s.platform = :ios, '14.0'
  s.swift_version = '5.9'
  s.source_files = 'Sources/**/*.{swift,h,mm}'
  s.public_header_files = 'Sources/NativeBiometricPlugin/OpenCVBiometricEngine.h'
  s.dependency 'Capacitor'
  s.dependency 'OpenCV-Dynamic-Framework', '~> 4.10'
  s.frameworks = 'Security', 'Foundation'
  s.pod_target_xcconfig = {
    'CLANG_CXX_LANGUAGE_STANDARD' => 'c++17',
    'DEFINES_MODULE' => 'YES'
  }
end
