#!/bin/ksh
# CIC 6801 coding menu stick V2.0.2 (e-series + f-series unified)
# Hot-insert only, after the CIC has booted.
# Overlay: CFW/codingmenu. Title: EWESB Coder.
# Footer: Made by Wozzify with Jmalm's CFW. Bottom right: V2.0.2
# Turn the iDrive knob to move, press to choose.
# READ reads REMOTE_HMI, A4A, A4A_REMOTE_APPS, TERMINAL_UI, CONNECTED_DRIVE, SVS
# over 127.0.0.1:6801 only and shows each value, including mixed values.
# After READ the menu shows six toggle lines, including SVS, on every car.
# Press a line to toggle it. There is no separate SVS Leave item.
# WRITE opens boxed confirm rows using >, then writes those six choices.
# WRITE is offered only after a successful READ. It asks once more.
# Settings opens Dump. FS PROBE is also in Settings on F-series.
# If the HmiMain layout is unknown, the menu still opens Settings and Close.
# READ and WRITE stay unavailable. Dump stays available.
# Back returns without writing.
# Dump copies L6Version.txt, hbdata.version, starter.cfg, HmiMain*.core, and
# /dev/fs0 to CICVER/ on the stick. Dump does not write coding and does not reboot.
# Dump is a Settings choice. Startup does not dump.
# WRITE writes the six chosen on/off values.
# After the DID 0x3000 write and read-back, the E-series writer starts
# STEUERN_CODIERUNG_MASTER_BEREICH (0x31 0x62) and
# STEUERN_CODIERUNG_REFERENZ_CRC (0x31 0x63), then read DID 0x3000 again.
# After a verified choice write the CIC is rebooted
# so coding refreshes. If every chosen value is already at the target, nothing
# is written and the CIC is not rebooted. A failed write, a failed
# read-back, or no change does not reboot.
# Does not scan other ports. Does not use TCP 10200.
# Does not write EEPROM, flash, fs0, or EFS as files.
#
# Marker: CFW/coding_menu
# Menu: CFW/codingmenu copied to /tmp/codingmenu
# Tools: CFW/diag_read, CFW/diag_route, CFW/diag_probe, CFW/diag_write_aktiv copied to /tmp
# Reboot helper: CFW/dspload sysreboot, only after a verified write
# Output: CODINGMENU/run-N/ and CODINGMENU.TXT
PATH=/bin:/usr/bin:/sbin:/usr/sbin:/opt/bin:/mnt/EFS_RO/opt/bin:/mnt/EFS_RO/bin:/proc/boot
export PATH
umask 022
USB=/fs/usb0
PAY="$USB/CFW"
LOG="$USB/CFWINSTALL.TXT"
MENU=/tmp/codingmenu
READBIN=/tmp/diag_read
WRITEAKTIV=/tmp/diag_write_aktiv
REBOOTBIN=/tmp/diag_dspload
REBOOTF=/tmp/codingmenu.reboot
RUN=

[ -d "$PAY" ] || exit 0
echo "CFW 6801 coding menu stick V2.0.2 (e-series + f-series unified)" > "$LOG" || exit 80
echo "coding_menu=1" >> "$LOG"
echo "diag_port=6801" >> "$LOG"
echo "diag_host=127.0.0.1" >> "$LOG"
echo "no_port_scan=1" >> "$LOG"
echo "no_10200=1" >> "$LOG"
echo "no_eeprom_write=1" >> "$LOG"
echo "no_flash_write=1" >> "$LOG"
echo "no_session_unlock=1" >> "$LOG"
echo "no_seed_key=1" >> "$LOG"
echo "reboot_only_after_verified_write=1" >> "$LOG"
echo "write_after_choice=1" >> "$LOG"
echo "ncs_master_copy=1" >> "$LOG"
echo "ncs_referenz_crc=1" >> "$LOG"
echo "flush_each_step=1" >> "$LOG"
exec >> "$LOG" 2>&1

flush() { /bin/sync 2>/dev/null; sync 2>/dev/null; }

stick_ok() { [ -d "$PAY" ]; }

USB_PULLED=0
record_pull() {
 where=$1
 USB_PULLED=1
 echo "USB_PULLED where=$where" > /tmp/codingmenu_usb_pulled.txt
 flush
 if stick_ok; then
  echo "USB_PULLED where=$where" >> "$LOG"
  echo "USB_PULLED where=$where" > "$USB/EJECT_OK.TXT"
  flush
 fi
}

trap 'RC=$?; if ! stick_ok; then record_pull trap_exit; fi; echo "LAUNCHER_EXIT rc=$RC usb_pulled=$USB_PULLED"; flush' EXIT

usbdir() {
 [ -d "$1" ] && return 0
 usbdir "${1%/*}" || return 1
 mkdir "$1" 2>/dev/null || [ -d "$1" ]
}

if [ ! -f "$PAY/coding_menu" ]; then
 echo "DIAG_REFUSED_NO_MARKER"
 flush
 exit 90
fi

echo "MODE coding_menu"
rm -f "$REBOOTF"
if [ ! -f "$PAY/codingmenu" ] || [ ! -f "$PAY/diag_read" ] || [ ! -f "$PAY/diag_write_aktiv" ] || [ ! -f "$PAY/diag_route" ] || [ ! -f "$PAY/diag_probe" ]; then
 echo "TOOL_MISSING"
 echo "EJECT_OK missing_tool no_reboot" > "$USB/EJECT_OK.TXT"
 flush
 exit 92
fi

cp "$PAY/codingmenu" "$MENU" && chmod 755 "$MENU" || { echo "MENU_COPY_FAIL"; flush; exit 93; }
cp "$PAY/diag_read" "$READBIN" && chmod 755 "$READBIN" || { echo "READ_COPY_FAIL"; flush; exit 93; }
cp "$PAY/diag_write_aktiv" "$WRITEAKTIV" && chmod 755 "$WRITEAKTIV" || { echo "WRITE_AKTIV_COPY_FAIL"; flush; exit 93; }
cp "$PAY/diag_route" /tmp/diag_route && chmod 755 /tmp/diag_route || { echo "ROUTE_COPY_FAIL"; flush; exit 93; }
cp "$PAY/diag_probe" /tmp/diag_probe && chmod 755 /tmp/diag_probe || { echo "PROBE_COPY_FAIL"; flush; exit 93; }
echo "diag_route_ready=1 diag_probe_ready=1"
echo "TOOLS_READY"
flush

N=1
while [ -d "$USB/CODINGMENU/run-$N" ]; do N=$((N + 1)); done
RUN="$USB/CODINGMENU/run-$N"
usbdir "$USB/CODINGMENU" || { echo "DIR_FAIL CODINGMENU"; flush; exit 91; }
usbdir "$RUN" || { echo "DIR_FAIL $RUN"; flush; exit 91; }
echo "stamp=run-$N" > "$RUN/meta.ini"
echo "diag_host=127.0.0.1" >> "$RUN/meta.ini"
echo "diag_port=6801" >> "$RUN/meta.ini"
echo "reboot_only_after_verified_write=1" >> "$RUN/meta.ini"
echo "write_after_choice=1" >> "$RUN/meta.ini"

LD_LIBRARY_PATH=/usr/lib:/lib:/lib/dll:/proc/boot:$LD_LIBRARY_PATH
export LD_LIBRARY_PATH
echo "MENU_START $RUN"
flush
"$MENU" "$RUN"
RC=$?
echo "MENU_EXIT $RC"
flush
if ! stick_ok; then record_pull after_menu; fi
"$MENU" restore
echo "KNOB_RESTORE $?"
flush

{
 echo "DIAG SUMMARY"
 echo "mode=coding_menu"
 echo "diag_host=127.0.0.1"
 echo "diag_port=6801"
 echo "write_after_choice=1"
 echo "menu_rc=$RC"
 echo "run=$RUN"
} > "$USB/DIAG.TXT"
flush

if [ -f "$REBOOTF" ]; then
 echo "REBOOT_ARMED logs_flushed"
 echo "REBOOT_PENDING $RUN" > "$USB/EJECT_OK.TXT"
 flush
 case "$REBOOTBIN" in
  /tmp/*) ;;
  *) echo "REFUSED_REBOOT_PATH $REBOOTBIN"; flush; exit 93 ;;
 esac
 if [ -f "$PAY/dspload" ] && cp "$PAY/dspload" "$REBOOTBIN" && chmod 755 "$REBOOTBIN"; then
  echo "REBOOT_HELPER_READY $REBOOTBIN"
  flush
  exec >>/dev/null 2>&1
  flush
  umount -f "$USB" 2>/dev/null || umount "$USB" 2>/dev/null || true
  umount -f /fs/usb0 2>/dev/null || true
  "$REBOOTBIN" sysreboot
  echo "REBOOT_RETURNED"
  exit 0
 fi
 echo "REBOOT_HELPER_MISSING no_reboot"
 echo "EJECT_OK $RUN no_reboot" > "$USB/EJECT_OK.TXT"
 flush
 exit 0
fi

echo "EJECT_OK $RUN no_reboot" > "$USB/EJECT_OK.TXT"
flush
exit 0
