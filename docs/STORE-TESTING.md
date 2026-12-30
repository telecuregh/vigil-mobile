# Vigil beta testing packet

## Google Play internal testing

**Candidate** — Vigil 2.42.0 (174), app.vigil.security, Android 10 or newer, target API 36. Only use the signed Play AAB. Keep the debug APK, private APK, Wear OS and Galaxy builds separate. Verify the version code is unused in Play Console.

**Signing decision** — The candidate uses Vigil’s existing release certificate as the expected delivery certificate, following this project’s original own-key plan. The local SHA-256 is `1B:25:EF:D6:C5:F2:9F:94:FB:E2:78:B4:6D:F4:96:75:3D:EE:1D:DD:5D:36:ED:78:19:AA:F7:A4:48:4D:E7:3B`. This is not confirmation of the console settings. Verify the app-signing certificate separately from the upload certificate. If Google generates a different key, update Android OAuth and server integrity configuration and rebuild with the actual fingerprint before testing. Never attach a key or password to review notes. [Android signing](https://developer.android.com/studio/publish/app-signing)

**Draft short description**

Check suspicious messages, links and calls. Review warnings on your phone.

**Draft description**

Vigil helps you spot warning signs in messages, links, emails and calls. Review why a warning appeared and choose what to do next. Checks can miss a scam or flag a legitimate message.

Choose whether to enable incoming call and text checks. These use call screening, call history and incoming SMS access. SOS can send a text to your chosen contacts, with location if allowed. App checks cover apps visible to Vigil. Optional Accessibility access reads visible text and links for scam warnings, fake screen protection and the app restrictions you set. Optional DNS filtering and VPN features use Android’s VPN service. Some features need an eligible plan or a network connection.

**Internal release notes**

Try the new Talk panel and Phone checkup in Ask Vigil. Check the map controls and review recent warnings with larger text. This edition limits installed-app checks to apps Android makes visible.

**Voice test coverage**

On a phone with speech recognition and a downloaded system voice, check microphone denial, then allow the microphone and try a synthetic question in quiet and noisy settings. Check spoken replies, interruption, Stop and audio routing with headphones. Repeat in airplane mode. The Google Play edition relies on system speech services. The Android 15 test image lacks both services, so the visible greeting and playback error on that image do not establish whether speech works on a supported phone. Check paid features with a reviewer account that has access.

**Setup and review gates**

1. Use Play Console → Testing → Internal testing. Add chosen testers, create a release, validate the AAB, review device coverage and share the opt-in link only after approval to distribute. Internal testing supports up to 100 testers. For affected new personal developer accounts, production access requires a separate closed test with at least 12 continuously opted-in testers for 14 days. [Tracks](https://support.google.com/googleplay/android-developer/answer/9859348?hl=en) · [Closed test rules](https://support.google.com/googleplay/android-developer/answer/14151465?hl=en)
2. Confirm the developer account is eligible for the VPN features. Complete the App content forms and prepare actual recordings on the Play build. Read [Play declarations and scripts](PLAY-STORE.md). Have a working reviewer plan and repeatable instructions for locked features. Supply credentials through Play Console only. Review foreground service types for location, microphone, media projection and special use. [App review](https://support.google.com/googleplay/android-developer/answer/9859455?hl=en) · [VPN](https://support.google.com/googleplay/android-developer/answer/12564964?hl=en) · [Foreground services](https://support.google.com/googleplay/android-developer/answer/13392821?hl=en)
3. The highest remaining risks are restricted SMS and call log access, optional Accessibility, VPN and screen sharing. Document incoming scam checks, SOS triggers and consent separately. Exceptions are subject to review. If a use is declined, redesign the affected workflow before resubmitting. Do not request broader access to work around a refusal. [SMS and calls](https://support.google.com/googleplay/android-developer/answer/10208820?hl=en) · [Accessibility](https://support.google.com/googleplay/android-developer/answer/10964491?hl=en)
4. Verify [privacy](https://vigil.getonthejob.com/privacy) and [deletion](https://vigil.getonthejob.com/delete-account) against the Play edition. Both returned HTTP 200 during preparation. Reconcile optional uploads including caller lookup, mail integration, push, answer reports and remote help with actual retention and sharing. Internal-only apps have a Data safety exemption. Complete Data safety before moving to closed testing. Check the in-app reporting control on generated answers and confirm delivery with a synthetic example. [Data safety](https://support.google.com/googleplay/android-developer/answer/10787469?hl=en) · [AI content](https://support.google.com/googleplay/android-developer/answer/13985936?hl=en)
5. Use Play builds for screenshots. On a real phone, start with permissions denied, check a synthetic message and review the log. Grant optional permissions one at a time. Verify Stop ends recording and screen sharing. Confirm no private updater, remote taps, checkout links or background wake service. Check Bluetooth and phone status with permission denied. Test the Play-delivered signing identity, OAuth, account deletion and denied access. Never test SOS against real emergency services. No guarantees of approval or complete detection.

## TestFlight

**Draft metadata** — Vigil, version 1.0 build 1, iPhone running iOS 17 or later. Proposed ID `app.vigil.security` must be registered with the Apple team or replaced with the registered ID. Feedback contact for confirmation is vigil@getonthejob.com. No login, purchases, background monitoring or broad Photos permission. No Android feature claims.

**Beta description**

Review suspicious English messages, email text and links on your iPhone. Select a screenshot or enter text. Vigil highlights common warning signs and provides steps to take if you have already responded. Rules run locally and can make mistakes.

**What to test**

Tap Try an example, then Check for warning signs. Check the explanation, link host and Read advice / Stop controls. Tap Clear and select a screenshot with synthetic text. Correct recognition errors and run the check again. Try a normal message, airplane mode, larger text and VoiceOver. Test the Next steps and Privacy tabs. Do not include real credentials or personal messages in feedback.

**Beta review notes**

No sign-in or hardware accessory is needed. The example contains an urgent request for a verification code and a shortened link. No destination is visited. Screenshot selection uses the system picker and text recognition runs on device. The app does not inspect installed apps, intercept messages, authenticate senders or scan iOS for malware. Reading assistance speaks the advice only.

**Before distribution**

1. Xcode 26+ and the iOS 26+ SDK are required for upload. The first [GitHub macOS job](https://github.com/telecuregh/vigil-mobile/actions/runs/52681934587) was blocked before execution by GitHub billing. Run the manual workflow after the account issue is resolved or run the checks in Xcode. Test a physical iPhone and confirm the seven standalone rules checks pass. [Apple requirements](https://developer.apple.com/news/upcoming-requirements/)
2. Publish the [iPhone privacy page](../ios/Review/privacy.html) and [support page](../ios/Review/support.html) on the developer’s public website. Confirm ownership and contact details. Link the public policy from the app and the app record before store review. The existing Android policy is not a substitute. Review the privacy manifest, App Privacy answers, age rating and export compliance against the final binary. The current design sends no check data to the developer. Account for any later SDK or analytics changes. [App privacy](https://developer.apple.com/app-store/app-privacy-details/) · [App Review Guidelines](https://developer.apple.com/app-store/review/guidelines/)
3. Configure the Apple Developer team, certificates and provisioning in Xcode. Create the App Store Connect record. Set `APPLE_TEAM_ID`, `IOS_BUNDLE_ID`, `IOS_BUILD_NUMBER` and run `ios/archive.sh` on a Mac. Validate in Organizer, upload to App Store Connect and wait for processing. Supply the beta description, feedback email, contact name, phone and review notes. Start with internal testers. The first external build goes through TestFlight App Review. [TestFlight](https://developer.apple.com/help/app-store-connect/test-a-beta-version/testflight-overview/) · [Test information](https://developer.apple.com/help/app-store-connect/test-a-beta-version/provide-test-information/)
