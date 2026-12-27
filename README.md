# EWESB Coder V2.0.1

e-series + f-series unified


## Community and risk

This is a community project with lots of community members. It is free for all for non-commercial community use. Commercial use is not allowed. It is provided as-is. Use it at your own risk. The authors and community members accept no responsibility for damage, coding changes, vehicle issues, or any action a user takes. Nobody is responsible for a user's own actions.

## Usage

Start the car and wait until the CIC screen is fully on. Then:

1. Plug the USB in.
2. Wait for the menu to appear.
3. The menu shows READ, Settings, and Close. Press READ. If the HmiMain layout is unknown, the menu still shows Settings and Close. READ, WRITE AKTIV, and Revert stay unavailable. Settings still has Dump.
4. See whether anything needs writing. After READ the menu also shows SVS. The SVS choice starts as SVS Leave. Press it to switch between SVS Leave and SVS aktiv.
5. If a write is needed, choose WRITE AKTIV and confirm. It writes only what is still nicht_aktiv. SVS is set to aktiv only when SVS aktiv is selected. Then the CIC reboots.
6. If all five are already aktiv and SVS Leave is selected, there is no write and no reboot. If SVS aktiv is selected and SVS is still nicht_aktiv, WRITE AKTIV still writes.
7. To put the five parameters back, open Settings and choose Revert. Revert is available only after a successful READ. Confirm Revert. It changes only the parameters that are currently aktiv back to nicht_aktiv. SVS is set to nicht_aktiv only when SVS aktiv is selected. Then the CIC reboots.
8. If all five are already nicht_aktiv and SVS Leave is selected, Revert does not write and the CIC does not reboot. If SVS aktiv is selected and SVS is still aktiv, Revert still writes.
9. Settings also has Dump. Dump copies L6Version.txt, hbdata.version, starter.cfg, HmiMain crash cores if present, and /dev/fs0 to CICVER/ on the stick. Dump does not write coding and does not reboot. Dump is a Settings choice. Startup does not dump. Dump stays available when the HmiMain layout is unknown.
10. A failed write, a failed read-back, or no change does not reboot.
11. Unplug the USB.

## USB stick

Copy `copie_scr.sh` and `CFW/` to the root of a FAT32 stick.

`CFW` must contain:

- `coding_menu`
- `codingmenu`
- `diag_read`
- `diag_write_aktiv`
- `diag_write_revert`
- `dspload`

Plug the stick in after the CIC has started. A stick already in the port at boot is ignored.

## F-series (CIC)

On an f-series CIC the stick detects the car automatically after a READ. After READ, choose WRITE AKTIV or Revert the same way as on e-series. WRITE AKTIV writes only the parameters that are still nicht_aktiv, Revert writes only the ones that are aktiv, and the CIC reboots after a successful write.

FS PROBE is optional. It is not required before the first write. If you run FS PROBE, it reads the coding and dumps the coding files. It does not change coding. If FS PROBE already ran on this boot, reboot the CIC, run READ again, then WRITE AKTIV or Revert.

Leave the stick in until the menu comes back, then Close and unplug.

The log line `SERIES_DETECTED` in the CODINGMENU folder records which series the stick detected. If the bottom line says Series unknown, run READ again.

## Debug (if the menu does not work)

1. Do a Read, then Write if needed.
2. Wait for the reboot, reinsert the USB stick, and do another Read to see if it updated.
3. If it did not, go to Settings and press Dump.
4. Wait for the dump to finish, then compress all of the files and send them.

CFW by JMalm.

## License

This software is licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.

It is free for all for non-commercial community use. Commercial use is not allowed. It is provided as-is, with no warranty. Use it at your own risk.

This is a community project with lots of community members. The authors and community members accept no responsibility for damage, coding changes, vehicle issues, or any action a user takes. Nobody is responsible for a user's own actions.

## V2.0.1 note

The stick now works on e-series AND f-series CIC head units. After a READ it detects the car automatically (logged as `SERIES_DETECTED` e or f). On e-series, WRITE AKTIV / Revert / SVS toggle work as before. On f-series, WRITE AKTIV / Revert use a different coding method and Settings also shows optional FS PROBE, which reads the coding and dumps the coding files (no coding change, no reboot). If the bottom line says Series unknown, run READ again.
