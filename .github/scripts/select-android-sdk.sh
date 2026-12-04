#!/usr/bin/env bash
set -euo pipefail

sdk=${OXWALD_ANDROID_SDK:-}

shared_sdk_is_usable() {
  local mount_options package_file api tool
  [[ $sdk == /* && $sdk != *$'\n'* && $sdk != *$'\r'* && -d $sdk ]] || return 1
  mount_options=$(findmnt --noheadings --raw --output OPTIONS --target "$sdk") || return 1
  [[ ,$mount_options, == *,ro,* ]] || return 1

  for package_file in \
    licenses/android-sdk-license \
    build-tools/36.0.0/source.properties \
    ndk/28.2.13676358/source.properties \
    cmake/3.22.1/source.properties; do
    [[ -s $sdk/$package_file && -r $sdk/$package_file ]] || return 1
  done
  for api in 34 35 36; do
    [[ -s $sdk/platforms/android-$api/android.jar && -r $sdk/platforms/android-$api/android.jar ]] || return 1
    grep -qsx "AndroidVersion.ApiLevel=$api" "$sdk/platforms/android-$api/source.properties" || return 1
  done
  for tool in \
    cmdline-tools/latest/bin/sdkmanager \
    platform-tools/adb \
    build-tools/36.0.0/{aapt2,apksigner,zipalign} \
    ndk/28.2.13676358/ndk-build \
    cmake/3.22.1/bin/{cmake,ninja}; do
    [[ -f $sdk/$tool && -x $sdk/$tool ]] || return 1
  done
  grep -Eq '^Pkg\.Revision[[:space:]]*=[[:space:]]*36\.0\.0[[:space:]]*$' "$sdk/build-tools/36.0.0/source.properties" &&
    grep -Eq '^Pkg\.Revision[[:space:]]*=[[:space:]]*28\.2\.13676358[[:space:]]*$' "$sdk/ndk/28.2.13676358/source.properties" &&
    grep -Eq '^Pkg\.Revision[[:space:]]*=[[:space:]]*3\.22\.1[[:space:]]*$' "$sdk/cmake/3.22.1/source.properties"
}

if shared_sdk_is_usable; then
  printf 'ANDROID_HOME=%s\nANDROID_SDK_ROOT=%s\n' "$sdk" "$sdk" >> "$GITHUB_ENV"
  printf '%s\n' "$sdk/platform-tools" "$sdk/cmdline-tools/latest/bin" >> "$GITHUB_PATH"
  printf 'available=true\n' >> "$GITHUB_OUTPUT"
  printf 'Using the runner Android SDK.\n'
else
  printf 'available=false\n' >> "$GITHUB_OUTPUT"
  printf 'Using standard Android SDK setup.\n'
fi
