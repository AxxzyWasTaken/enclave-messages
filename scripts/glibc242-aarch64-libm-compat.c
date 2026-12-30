/* Pin aarch64 libm symbols introduced in glibc 2.43 back to GLIBC_2.17
 * so cross-built binaries run on both glibc 2.42 (Flatpak/Fedora) and 2.43 (Arch). */
#if defined(__aarch64__) && defined(__linux__)
__asm__(".symver __compat_sinhf,sinhf@GLIBC_2.17");
__asm__(".symver __compat_coshf,coshf@GLIBC_2.17");
__asm__(".symver __compat_acoshf,acoshf@GLIBC_2.17");
__asm__(".symver __compat_acosf,acosf@GLIBC_2.17");
__asm__(".symver __compat_asinf,asinf@GLIBC_2.17");
__asm__(".symver __compat_atan2f,atan2f@GLIBC_2.17");

extern float __compat_sinhf(float);
extern float __compat_coshf(float);
extern float __compat_acoshf(float);
extern float __compat_acosf(float);
extern float __compat_asinf(float);
extern float __compat_atan2f(float, float);

float __wrap_sinhf(float x) { return __compat_sinhf(x); }
float __wrap_coshf(float x) { return __compat_coshf(x); }
float __wrap_acoshf(float x) { return __compat_acoshf(x); }
float __wrap_acosf(float x) { return __compat_acosf(x); }
float __wrap_asinf(float x) { return __compat_asinf(x); }
float __wrap_atan2f(float y, float x) { return __compat_atan2f(y, x); }
#endif
