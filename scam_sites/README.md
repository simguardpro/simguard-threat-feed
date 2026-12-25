# Scam website list

The SIMGUARD app downloads this folder a few times a day and checks links against it on the
phone. No link ever leaves the phone.

- `index.json` and `index.json.sig`: the small signed file the app fetches each time.
- `base-N.bin`: every listed site as a 6-byte fingerprint. Rebuilt about every three weeks.
- `allow.txt`: one site per line that must never be listed. Add a site here if a real one gets flagged.
- `extra.txt`: one site per line to list even though the sources do not have it.

Built by `scripts/build_scam_sites.py`, run by the "Scam site list" action. The action refuses
to publish if the list shrinks by half or falls outside its normal size.

Sources: PhishDestroy "destroylist" (MIT licence). Real, popular sites are removed using the
Majestic Million (CC BY 3.0), the Chrome UX Report top sites (CC BY 4.0) and the Public Suffix
List (MPL 2.0). Those three are used for cleaning only and are not redistributed here.
