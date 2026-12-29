# ALAN Shield Android

This is an Android Studio source project for an experimental, DNS-only local VPN ad/tracker filter.

## Build
1. Open this folder in Android Studio.
2. Allow Gradle sync and install Android SDK 35 if prompted.
3. Select Build > Build Bundle(s) / APK(s) > Build APK(s).
4. Install the debug APK on a test device.

## Important limitations
- This is an early prototype, not a finished security product.
- It handles IPv4 UDP DNS queries routed to the local VPN DNS address.
- DNS-over-HTTPS, DNS-over-TLS, IPv6 DNS, DNS over TCP, and ads served from the same domain as app content may bypass filtering.
- The included blocklist is intentionally small. The app does not yet have an in-app blocklist downloader/editor or live statistics screen.
- The VPN routes only the local DNS endpoint, not all device traffic. If DNS behavior is abnormal, turn ALAN Shield off in the app or Android VPN settings.
- Test on a secondary connection first. No guarantee of blocking every ad or malicious domain.

## Blocklist files
The app can read `blocklist.txt` and `allowlist.txt` from its private app files directory, but a UI import/export workflow still needs to be implemented.
