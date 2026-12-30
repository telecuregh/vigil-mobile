# Vigil on Google Play: what the edition contains and what to declare

Review the current Google Play declarations before each submission. Passing local checks cannot guarantee approval.
Do not call Vigil an antivirus anywhere: not in the listing, the forms, the screenshots or replies to reviewers.
There is no malware engine and no lab test behind that word.

**Before every Play release**
```
tools/prepare-play-beta.sh                                             # see README.md for required local settings
python3 tools/audit-play.py                                             # source and docs only, any time
python3 tools/audit-play.py --built                                     # after ./gradlew :app:bundlePlay -PplayCert=...
```
The audit stops the release if a permission, service or left-out feature appears that this page does not cover.

---

## 1. Why this edition leaves things out

Google's rule on monitoring: an app may send one person's data to another person only if the whole app is made and marketed for
parents watching their children or companies managing employees. Other adults may not be tracked at all, even when they agree
and even with a notice on screen. Pointing people to a copy outside Play that has the forbidden part is also not allowed.
([Malware policy, stalkerware](https://support.google.com/googleplay/android-developer/answer/9888380))
The `isMonitoringTool` flag is for those apps, and its value must match the listing. Vigil is an all-purpose app, so the flag is
**not** set. ([Use of the isMonitoringTool flag](https://support.google.com/googleplay/android-developer/answer/12955211?hl=en))

So the Google Play edition does not monitor another person. The direct-download and Galaxy editions keep everything.

| Feature | What it sent, and to whom | Google Play edition |
|---|---|---|
| Family map, live view, places, speed alerts | This phone's position to family phones | **Left out** |
| Caregiver alerts, "protection stopped" notices | Scam calls and messages on this phone, to family | **Left out**, sending and receiving |
| Parental reports to a parent's phone | State of the child's phone, PIN tries | **Left out**, sending and receiving |
| Drive reports | Trips, speed, hard braking, to family | **Left out.** Trips stay in the phone's own log |
| Behavior lock texting contacts | A text with this phone's place, sent by itself when someone unfamiliar uses the phone | **Left out** |
| Crash alert | Position to the family server | **Changed.** A text to the person's own SOS contacts instead |
| Organization enrollment and commands | Detection counts to an admin; locate, ring, message, lock, erase | **Left out**, with device admin |
| Remote access without asking | Screen of an unattended phone | **Left out**, on both ends |
| Remote control (accessibility or Shizuku) | Taps and typing by a helper | **Left out.** A helper can only point |
| Closing Android settings pages that switch Vigil off | Nothing sent | **Left out.** Google allows blocking that through accessibility only in parental or company apps ([permissions policy](https://support.google.com/googleplay/android-developer/answer/9888170?hl=en)) |
| Self-updater | Nothing about people | **Left out** ([Device and Network Abuse](https://support.google.com/googleplay/android-developer/answer/9888379?hl=en)) |
| Remote help, watching only | Screen, to one family member | **Kept.** The owner taps Allow each time, then Android's own box; a notice with Stop stays up; 15 minutes at most |
| SOS texts | The person's own message and place, by their own tap | **Kept** |
| Parental limits on the phone itself (screen time, app limits, web filter, PIN) | Nothing | **Kept.** Everything stays on that phone |
| Pairing a parent's phone for PIN resets | Nothing: two numbers typed by hand | **Kept** |
| Family group | Phone names on one plan | **Kept** for the shared plan and remote help |
| Vault sync | Own vault, end-to-end encrypted, to the same person's phones | **Kept** |

The parts are removed when the app is built (`Edition.FULL` is a compile-time constant), not hidden. The app says what is missing under
More, About this edition, and never mentions another way to get it.

**A family with mixed editions.** The phone tells Vigil's server which edition it is. The server then never counts a Play phone as
someone who will be warned, never reports it as sharing its place, and switches off any sharing it had. If a child's phone reported to
a parent and moves to the Play edition, the parent is told that the reports ended.

---

## 2. Forms to fill in (Play Console, App content)

Paste the text in the quotes.

### Privacy policy, sign-in details, ads, audience, health
- Privacy policy: `https://vigil.holysteps.org/privacy`. Data deletion: `https://vigil.holysteps.org/delete-account`, and in the app More, Delete my data.
- Ads: **No**.
- Target audience: **18 and over**. Do not select any age under 18: Vigil is for adults who set limits on a child's phone, and
  choosing children brings in the Families rules, under which an app aimed at children may not ask for location ([permissions policy](https://support.google.com/googleplay/android-developer/answer/16558241?hl=en)).
- Health apps form: every app must send it. Choose **"My app doesn't provide any health features"**. ([Health apps declaration](https://support.google.com/googleplay/android-developer/answer/14738291?hl=en))
- Content rating: utility, no user-to-user content, no gambling, no violence.
- Sign-in details: *some parts need a license.* Give the reviewer a **Family plan** key that works on two phones, and the review notes in section 4.

### SMS and Call Log
Permissions: `RECEIVE_SMS`, `READ_CALL_LOG`, `SEND_SMS`. Not requested: `READ_SMS`.
Google keeps these for default handlers and allows some other uses for a time, after review. Two of them fit:
"Caller ID, spam detection, and/or spam blocking" and "Physical safety / emergency alerts to send SMS".
Do **not** pick the anti-phishing use: Google asks for a track record in analyst reports or tests, and Vigil has none.
([SMS and Call Log permissions](https://support.google.com/googleplay/android-developer/answer/10208820?hl=en))

Core functionality, tick: *Caller ID, spam detection, and/or spam blocking* and *Physical safety/emergency alerts to send SMS*.
> Vigil's main purpose is to detect and block scam and spam calls and texts. It holds Android's call screening role.
> RECEIVE_SMS: each incoming text is checked on the phone the moment it arrives, and the user is warned if it is a scam. Android has no other way for a non-default app to see the full text and sender number of an incoming SMS before the user acts on it. Vigil does not read stored messages and does not request READ_SMS.
> READ_CALL_LOG: used while a call comes in to see whether this number has called before, was answered, or rang and hung up, which is how Vigil tells a spam campaign from a known caller. It also shows recent callers so the user can identify or block them. The call log stays on the phone. If the user turns on online caller ID, the single number of a caller who is not in the contacts is looked up on our server.
> SEND_SMS: only for SOS. The user picks the emergency contacts and writes the message. It is sent when the user taps SOS, or when crash detection or fall alert, which the user turned on, gets no answer for 30 seconds. An SMS intent would not work then, because it needs a person to press Send.
> None of this data is sold, used for ads, or sent to another person.

### Accessibility
Not an accessibility tool: `isAccessibilityTool` is not set. One service, `VigilAccessibilityService`.
([Use of the AccessibilityService API](https://support.google.com/googleplay/android-developer/answer/10964491?hl=en))
> The service reads the text and links shown on the screen and which app is open. It warns about dangerous links and scam emails as they appear, warns when another app draws a fake window over a banking app, pauses before a banking app opens during a call from an unsaved number, and shows the app locks and app limits the user set on this phone.
> Before Android's switch is opened, the app shows a separate disclosure of what is read, what for and where it goes. Vigil goes on only after "Agree and continue".
> Screen content is checked on the phone and is not transmitted. Only the link or sender that caused a warning is kept, in the log on the phone.
> The service does not change settings, does not stop anyone from turning Vigil off or uninstalling it, does not act by itself in other apps, does not record calls, and cannot be used by another person. Its only actions are opening Vigil's own lock or pause screen and going to the home screen, when an app limit, lock or blocked site set on this phone applies or when it finds a fake window over a banking app.

### App visibility

The Play manifest removes `QUERY_ALL_PACKAGES`. Checks cover apps visible to Vigil.
Change Watch cannot compare a complete package inventory on Android 11 and later.
See [Google's broad package visibility policy](https://support.google.com/googleplay/android-developer/answer/10158779?hl=en).

### VPN service
Two services on Android's VPN service. Category if VPN is not chosen as core: *device security*.
([VpnService](https://support.google.com/googleplay/android-developer/answer/12564964?hl=en))
> Vigil VPN encrypts the phone's traffic to a WireGuard server that the user chooses and blocks known scam, ad and tracker sites. Network Guard has no remote server: it checks site lookups on the phone and blocks known scam sites, and the sites a parent blocked on this phone.
> Before Android's VPN question, the app shows its own disclosure and waits for "Agree and continue". Traffic is not collected, sold, changed or used for ads. Our server keeps the VPN key and the amount of data used per month.

Google's page does not say how it treats a VPN service without a server, so explain Network Guard as above.

### Foreground services
Each type needs a description, what happens if it is interrupted, and a video. ([Foreground service declaration](https://support.google.com/googleplay/android-developer/answer/13392821?hl=en))

| Type | Service | Paste | If it is stopped |
|---|---|---|---|
| `FOREGROUND_SERVICE_LOCATION` | `DriveMonitorService` | Crash detection the user turns on. While driving, it compares speed before and after an impact. | A crash would go unnoticed. |
| | `TrackerWatchService` | The user taps to watch for Bluetooth trackers moving along with them. Needs position to tell "following me" from "nearby". | A hidden tracker would be missed. |
| | `CellGuardService` | The user turns on a watch for fake cell towers. Android treats tower data as location. | The warning would come too late. |
| `FOREGROUND_SERVICE_MICROPHONE` | `CallAudioService` | The user taps to check up to 60 seconds of a call on speaker for a computer-made voice. A notice is shown. Audio is not saved or sent. | The check would end without an answer. |
| `FOREGROUND_SERVICE_MEDIA_PROJECTION` | `RemoteCaptureService` | The user shares the screen with one family member for help, after Allow and Android's own box. Ends after 15 minutes or with Stop. | Sharing would end. |
| `FOREGROUND_SERVICE_SPECIAL_USE` | `VigilVpnService`, `LocalVpnService` | The VPN and the on-phone site filter described above. No other type fits a VPN that the user switches on. | The phone would lose its protection or its connection. |
| | `MotionWatchService` | The user turns on snatch lock (locks Vigil when the phone is grabbed) or fall alert (countdown, then a text to their SOS contacts). Reads motion sensors continuously with the screen on or off. It also has the `location` type while fall alert is on and location is allowed, only so the SOS text can say where the phone is. No other type fits: `health` is for fitness tracking and body sensors. | A grab or a fall would go unnoticed. |

Geofencing stops being an accepted reason on January 27, 2027. This edition has no geofences, so nothing changes.
([2026 foreground service changes](https://support.google.com/googleplay/android-developer/answer/16965181?hl=en))

### Location
`ACCESS_FINE_LOCATION`, `ACCESS_COARSE_LOCATION`. **No** `ACCESS_BACKGROUND_LOCATION`, so there is no background location form or video.
From January 27, 2027, precise location needs its own form. ([Minimum scope](https://support.google.com/googleplay/android-developer/answer/17033915?hl=en))
> Precise location is needed to tell a tracker that follows the user from one that is only nearby, to detect a crash from a sudden stop, to name the cell tower in use, and for the map link in the SOS text the user sends. Approximate location is off by up to a few kilometers and cannot do any of these. Location is not sent to our server.

### Other permissions, if a reviewer asks
| Permission | Why |
|---|---|
| `READ_CONTACTS` | To know which callers and senders the user saved. Never uploaded. The contact picker cannot answer that for an unknown incoming call. Broad access is restricted from January 27, 2027 ([policy preview](https://support.google.com/googleplay/android-developer/answer/16909972)). |
| `READ_PHONE_STATE` | Notice that a call starts and ends. |
| `ANSWER_PHONE_CALLS` | The Decline button on the user's own watch. Asked for only there. |
| `com.android.alarm.permission.SET_ALARM` | Setting an alarm or timer in the clock app when the user asks the assistant. |
| `CALL_PHONE` | Calling an SOS contact with one tap, and calling a contact the user asks the assistant to call, after confirming. |
| `CAMERA` | QR codes, the hidden-camera finder, and photos of an unknown user, which stay encrypted on the phone and are off by default. |
| `RECORD_AUDIO` | The voice check above, and speaking to Ask Vigil. Background "Hey Vigil" listening is not in this edition. |
| `PACKAGE_USAGE_STATS` | Screen time on this phone. Stays on the phone. |
| `SYSTEM_ALERT_WINDOW` | The caller card over a ringing call, and the pointer during remote help. |
| `HIDE_OVERLAY_WINDOWS` | Hides other apps' windows over Vigil's own screens. |
| `POST_NOTIFICATIONS`, `VIBRATE`, `RECEIVE_BOOT_COMPLETED`, `USE_BIOMETRIC`, `INTERNET`, `FOREGROUND_SERVICE` | Ordinary use. |
| `ACCESS_NETWORK_STATE`, `ACCESS_WIFI_STATE`, `CHANGE_WIFI_STATE`, `CHANGE_WIFI_MULTICAST_STATE`, `NEARBY_WIFI_DEVICES` | Checking the Wi-Fi the phone is on, and finding smart devices on the user's own network. |
| `BLUETOOTH`, `BLUETOOTH_ADMIN`, `BLUETOOTH_CONNECT`, `BLUETOOTH_SCAN` | Finding Bluetooth trackers. |
| `QUERY_ADVANCED_PROTECTION_MODE` | To say honestly which Vigil features Android's Advanced Protection switches off. |
| Notification access | Checking chat and email notices for scams, on the phone. |
| Autofill and passkey provider | The password vault. Google's pages list no Play form for either. |

### AI-generated content
Ask Vigil can chat with a small AI on the phone. Each AI answer has **Report answer**, which sends that one answer to Vigil without leaving
the app. ([AI-generated content](https://support.google.com/googleplay/android-developer/answer/13985936?hl=en)) Someone has to read the reports:
they arrive in the operations inbox and stay in the `ai_reports` table for 90 days.

### Payments
Free installation with optional auto-renewing Google Play subscriptions. The Play Billing library adds `com.android.vending.BILLING`. No links to external checkout. The license screen supports purchase, restore and subscription management. Google provides the localized price and renewal period.

| Product ID | Plan | monthly (P1M) USD | yearly (P1Y) USD | Device seats |
| --- | --- | ---: | ---: | ---: |
| vigil_personal | Personal | 4.99 | 39.99 | 1 |
| vigil_premium | Premium | 8.99 | 69.99 | 1 |
| vigil_family | Family | 12.99 | 99.99 | 5 |

Use the exact lowercase base plan IDs `monthly` and `yearly`. The Family plan covers device seats only for features available in the Play edition. Do not advertise private-build monitoring features.

The verification service defaults to disabled. A configured server account with Play Developer API access is required. Use `VIGIL_PLAY_BILLING=test` only in a controlled internal test with license testers. Test purchases must be isolated from production. The app sends the purchase token to Vigil for Google verification. Only a digest is retained for matching. The app acknowledges only after activation. Review purchase history disclosures, privacy policy and app-signing certificate before distribution.

Before enabling sales, test pending and declined payments, cancellation before expiry, renewal, grace period, account hold and recovery, refunds, restore after reinstall and Family seat enforcement. Verify revocation and renewal handling against real Play events before production. [Google testing guide](https://developer.android.com/google/play/billing/test)

---

## 3. Data safety form

"Collected" means it leaves the phone, also when only our own server gets it. What stays on the phone is not listed.
([Data safety definitions](https://support.google.com/googleplay/android-developer/answer/10787469?hl=en))

- Is data collected or shared? **Yes.** Encrypted in transit? **Yes.** Can users ask for deletion? **Yes.**
- Purpose everywhere: **App functionality**; for the entries marked S also **Fraud prevention, security, and compliance**.
- Shared: **No** for every row. Each transfer is to a company working for Vigil or starts from the user's own action.

| Data type | Collected | Optional? | What it is |
|---|---|---|---|
| Personal info: Name | Yes | Optional | The phone's name, and a name typed for a number or an access request |
| Personal info: Email address | Yes | Optional | Addresses the user adds for breach checks, or gives when asking for access. S |
| Personal info: Phone number | Yes | Optional | One caller's number when online caller ID is on, or a number the user reports. S |
| Purchase history (Financial info) | Yes | Optional | Which license runs on the phone |
| Emails | Yes, temporary | Optional | Only with "Backup check on Vigil's own server" on: the words of a message, with addresses, numbers and link paths removed. Not stored. S |
| SMS or MMS | Yes, temporary | Optional | Same setting |
| Other in-app messages | Yes, temporary | Optional | Same setting, for chat notices. Also a question to Ask Vigil's cloud backup, if that is on |
| Web browsing history | Yes, temporary | Optional | One link the user checks online, and the website part of an email sender's address. S |
| Files and docs | Yes, temporary | Optional | The SHA-256 fingerprint of a file or app, never the file. S |
| Other user-generated content | Yes | Optional | Places typed into map search, scam reports, reported AI answers, make and model of smart devices the user asks to check |
| Other actions (App activity) | Yes | Optional | That a remote help session took place, with whom and when |
| Videos | Yes, temporary | Optional | The screen during remote help, held in memory while the session runs |
| Device or other IDs | Yes | **Required** | A random install number. With a license: a one-way hash of the Android ID, the phone model and versions, and a push token. S |
| App info and performance: Diagnostics | Yes | Optional | Sent to Google by ML Kit, the on-phone text reader in "Look at this": phone model and Android version, app name and version, a per-install identifier, timing, input size and error codes. Never the picture or the words. [Google's disclosure](https://developers.google.com/ml-kit/android-data-disclosure). Also count its identifier under Device or other IDs |

**Not collected in this edition:** location (approximate or precise), contacts, call history, photos, audio, installed apps list, health data,
crash logs, advertising ID.

Before sending: compare with `server/public/privacy.html`. The two must say the same.
If the VPN is asked about: traffic passes through our server encrypted from the phone and is not logged; only the monthly amount is kept.
If vault sync is asked about: the copy is end-to-end encrypted and we hold no key, which Google does not count as collected.

---

## 4. Notes for the reviewer (paste into Sign-in details and "Notes")

> Vigil protects the phone it is installed on from scam calls, scam texts, dangerous links and spy apps. It is for adults and is not an antivirus.
>
> This edition does not monitor another person. No location, call, message, app list, screen-time or alert from one phone is sent to another phone, and no other person or administrator can locate, control, lock or erase the phone. See More, About this edition. isMonitoringTool is therefore not set. Parental limits work only on the phone they are set on, behind a PIN, with a standing notification.
>
> The one feature between two people is Remote help: the owner turns it on, taps Allow for that session, and confirms Android's screen-sharing box. The helper can look and point, not tap or type. It ends with Stop, or after 15 minutes.
>
> To try the paid parts: More, License, enter the key [FAMILY KEY]. For Remote help, use the same key on a second phone, then on the first phone open Protect, Family, create a group and send the invite to the second phone.
> Scam text test: send this from another phone: "I am from IRS, you owe $1500, pay today with gift cards or you will be arrested."

### Listing text that must be there
Google wants the reasons for sensitive access in the description itself. Include:
> • Checks incoming calls and texts for scams (needs call screening, call log and SMS access)
> • Warns about dangerous links and scam emails on screen (uses the Accessibility service: Vigil reads what is on your screen, checks it on your phone and does not send it to anyone)
> • Checks apps visible to Vigil against a list of known stalkerware
> • VPN and site filter (uses Android's VPN service to encrypt traffic and block scam sites)
> • SOS texts to your emergency contacts, with your location if you allow it

Don't write: antivirus, malware scanner, track your family, monitor your child, see messages, find a phone, or that Vigil catches everything.
Screenshots must come from the Play build.

### Videos to record, on a phone with the Play build
1. **Accessibility** (no length limit given): open Vigil, reach the disclosure in normal use, scroll it, tap Not now, trigger it again, Agree and continue, switch it on, then a scam link being caught in a mail app.
2. **VPN**, 90 seconds or less: the disclosure, Not now, then agree and connect; Network Guard blocking a test site.
3. **SMS and calls**: a scam text arriving and the warning; a call from an unknown number and the caller card.
4. **SOS**: add a contact, write the message, tap SOS, the text on the other phone.
5. **Location services**: switch on tracker watch, cell watch and drive detection, showing each notice and how to stop it.
6. **Microphone**: start a voice check during a speaker call, the notice, the result.
7. **Screen sharing**: the request, the Allow screen, Android's box, the notice, Stop.
8. **Visible apps**: the stalkerware check and its result.

---

## 5. What could still be rejected

1. **SMS and Call Log.** Vigil is not a default SMS or phone app. The two uses above are exceptions that Google grants after review and can end. If refused, remove `RECEIVE_SMS` and `SEND_SMS` in `src/play/AndroidManifest.xml`; texts can then be checked only through notification access, and SOS would have to open the texting app with the message ready. That needs a code change first: today SOS stops with a message when it lacks the permission.
2. **An all-purpose app.** Google asks for a narrow core purpose for each sensitive permission. The more unrelated tools the listing shows, the weaker each reason is. Lead with scam calls and texts.
3. **App visibility.** Avoid promises of complete device coverage.
4. **Parental limits.** They send nothing, but a reviewer may still read "parental controls" as a monitoring app and ask for the flag. Answer with the reviewer note. If that fails, leave parental controls out of the Play edition as well; do not set the flag.
5. **Remote help.** Showing a screen to someone else is also how support scams work. If Google objects, remove `RemoteCaptureService` and the `remotehelp` screen.
6. **Vigil's website offers the direct download, which has the left-out features.** The app does not mention it, but Google forbids leading people to such a copy, and a reviewer may follow the privacy link to the home page. Safest: no download link or family-tracking text on the pages the app and listing link to (privacy, terms, data deletion). `-PplayLinks=true` opens the pricing page, which makes this worse.
7. **Always-on location services.** Google wants location in a foreground service to continue something the user started and to end soon after. Drive detection, tracker watch and cell watch are started by the user but can run for days.
8. **The decoy password list and wallet backup** (Honeypot) are bait for other apps. Explain them if asked; they contain no real data.
9. **Photos of an unknown user.** Off by default, stored on the phone only, taken only while Vigil is on screen. A reviewer may still see hidden recording.
10. **Upcoming rules:** precise location and contacts on January 27, 2027; local network access and Android 17 forms on August 25, 2027. New app updates must target Android 16 (API 36), Wear OS Android 15 (API 35), which both builds do ([target API level](https://support.google.com/googleplay/android-developer/answer/11926878?hl=en)).

---

## 6. Signing and accounts

- Give Google the existing `vigil-release-v2` key when Play asks about app signing, or put Google's new certificate in `VIGIL_PLAY_CERT_SHA256` and the server's `PLAY_CERT_SHA256`. Without the right value the app takes itself for a tampered copy.
- With the same key, a phone can move between the direct and the Play edition in place. Sharing then ends as described in section 1.
- Google Play Protect and Play Integrity: see `docs/STORE-RELEASE.md`.
