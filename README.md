# EWESB Coder V2.0.2

e-series + f-series unified


## Community and risk

This is a community project with lots of community members. It is free for all for non-commercial community use. Commercial use is not allowed. It is provided as-is. Use it at your own risk. The authors and community members accept no responsibility for damage, coding changes, vehicle issues, or any action a user takes. Nobody is responsible for a user's own actions.

## Usage

Start the car and wait until the CIC screen is fully on. Then:

1. Plug the USB in.
2. Wait for the menu to appear.
3. The home menu shows READ, Settings, and Close. READ sits in the middle of the view. Settings and Close sit under READ. Press READ. If the HmiMain layout is unknown, the menu still shows Settings and Close. READ and WRITE stay unavailable. Settings still has Dump and Back.
4. After a successful READ the menu shows six toggle lines: REMOTE_HMI, A4A, A4A_REMOTE_APPS, TERMINAL_UI, CONNECTED_DRIVE, and SVS, each aktiv or nicht_aktiv. This is shown on every car, including F-series and series unknown. Press a line to toggle it. There is no separate SVS menu item. WRITE, Settings, and Close sit under the six lines.
5. WRITE opens the confirm screen. Each planned change is a boxed row using >, for example REMOTE_HMI nicht_aktiv > aktiv or A4A aktiv > nicht_aktiv. Back returns without writing. WRITE writes those six choices. Then the CIC reboots.
6. If the six choices already match the READ values, WRITE does not write and does not reboot.
7. Settings shows Dump and Back. On an F-series car, Settings also shows FS PROBE. FS PROBE is not shown on E-series or when series is unknown. Dump copies L6Version.txt, hbdata.version, starter.cfg, HmiMain crash cores if present, and /dev/fs0 to CICVER/ on the stick. Dump does not write coding and does not reboot. Dump is a Settings choice. Startup does not dump. Dump stays available when the HmiMain layout is unknown.
8. A failed write, a failed read-back, or no change does not reboot.
9. Unplug the USB.

## USB stick

Copy `copie_scr.sh` and `CFW/` from `usb` to the root of a FAT32 stick.

`CFW` must contain:

- `coding_menu`
- `codingmenu`
- `diag_read`
- `diag_route`
- `diag_probe`
- `diag_write_aktiv`
- `dspload`

Plug the stick in after the CIC has started. A stick already in the port at boot is ignored.

## F-series (CIC)

On an f-series CIC the stick detects the car automatically after a READ. After READ the menu shows the same six toggles, including SVS. WRITE writes the six choices on the file route. The CIC reboots after a successful write.

FS PROBE is optional. It appears in Settings only on F-series. It is not required before the first write. If you run FS PROBE, it reads the coding and dumps the coding files. It does not change coding. If FS PROBE already ran on this boot, reboot the CIC, run READ again, then WRITE.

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

## V2.0.2 note

The stick works on e-series AND f-series CIC head units. After a READ it detects the car automatically (logged as `SERIES_DETECTED` e or f) and shows six toggles, including SVS, on every car. WRITE writes those six choices. Confirm rows use `>`. Settings shows Dump and Back. On f-series, WRITE uses the file route and Settings also shows optional FS PROBE, which reads the coding and dumps the coding files (no coding change, no reboot). FS PROBE is not shown on e-series. If the bottom line says Series unknown, run READ again.
