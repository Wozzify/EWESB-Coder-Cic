Required Notice: Copyright (c) 2026 josemalm32 (https://github.com/josemalm32)
Required Notice: Install menu by jmalm and scrypt_tokens

This coding menu copies the plug-in interaction from bmw-cic-mmi `com/instmenu`
at commit `0c9c3b160d7c8b5ddc32083ad2b8d2b08844048f`: the layer-manager overlay,
libgf drawing, 5x7 font, and the iDrive knob read and mute through HmiMain.

The install menu is licensed under the PolyForm Noncommercial License 1.0.0
(`LICENSE.md`). Its screen code comes from AAPlugin's installer progress screen.
The knob code is `com/instmenu/src/instmenu_core.h`, copied here as
`codingmenu_core.h`.

Not included: BMW firmware. Only symbol names and code patterns are referenced.
This menu does not install plugins or extract flash. After a verified aktiv
write the launcher reboots the CIC so coding refreshes.
