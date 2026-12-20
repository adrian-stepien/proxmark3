# Proxmark5 CEP — Flipper Zero link

The **CEP (Type-C Extended Port)** is the side USB-C port on the PM5 — the one
**not** used for flashing/DFU. It lets a Flipper Zero, running the
[Proxmark5_FlipperZero_FAP](https://github.com/RfidResearchGroup/Proxmark5_FlipperZero_FAP)
app, talk to the PM5 over a one-shot UART handshake followed by standard PM3
NG command/response frames carried over SPI. PM5 firmware includes CEP by default.

## Contents

- [Build](#build)
- [Physical hookup](#physical-hookup)
- [Installing the app](#installing-the-app)
- [What works today](#what-works-today)
- [Standalone Modes](#standalone-modes)
- [What doesn't (yet)](#what-doesnt-yet)
- [Status / debugging](#status--debugging)
- [Notes](#notes)

---

## Build

Build as usual, CEP is available by default. (`SKIP_CEP=1` to remove CEP support)

To confirm it's in, check that the build banner's `Included options:` line
lists `CEP`.

---

## Physical hookup

- Use the **side** USB-C port.
- Attach a Flipper Zero fitted with the Flipper transfer module/cable, running
  the Proxmark5_FlipperZero_FAP app.
- The Flipper supplies 5V to the PM5 via USB OTG when the app launches.
- Use a **fully wired** USB-C cable. The link carries UART and SPI over the
  connector rather than USB, so it needs conductors a charge-oriented cable does
  not have. Wattage is not the thing to look at, and neither is thickness: plenty
  of 100W cables are thick from their power copper alone and are USB 2.0 only,
  omitting both the SuperSpeed pairs and the SBU lines. Go by the speed marking —
  5 Gbps or faster is wired for this, 480 Mbps or `USB 2.0` is not. A link that
  never comes up with a known-good Flipper and app is usually the cable.

---

## Installing the app

The app is not in the Flipper app catalog yet. Build and install it from the
[FAP repo](https://github.com/RfidResearchGroup/Proxmark5_FlipperZero_FAP)
with [uFBT](https://pypi.org/project/ufbt/): connect the Flipper over USB and
run `ufbt launch` in the repo. It then appears under Apps → RFID → Proxmark5.

RF functions need the PM5 FPGA image loaded first (see
[Getting Started](./Getting_Started_With_PM5.md#flash-the-fullimage-fpga-and-bwm)).

---

## What works today

The app's menus, described in full in the
[FAP README](https://github.com/RfidResearchGroup/Proxmark5_FlipperZero_FAP#readme):

- **Read**: HF 14a, Hitag2 and EM4100 UIDs, T5577 configuration. Reads can be
  saved and reopened.
- **Capture**: LF and HF waveforms, saved as `.pm3` files the client can load.
- **Hardware**: link, battery, Wi-Fi and BLE status, antenna check, the
  `hw status` report, and BWM power settings.

| | |
| :-: | :-: |
| ![Main menu, connected](../../img/pm5/fap-main-menu.png) | ![LF antenna sweep](../../img/pm5/fap-lf-sweep.png) |
| ![Hardware Status, power](../../img/pm5/fap-hw-status-power.png) | ![BWM power settings](../../img/pm5/fap-bwm-power.png) |

On the PM5 side, any standard command works over CEP as over USB, including
`hf`/`lf` once the FPGA image is loaded. `CMD_CEP_STATUS` returns a compact
binary snapshot (CEP link state, BWM battery, firmware version) for the
app's Hardware Status page.

## Standalone Modes

Open **Hardware → Standalone Modes**. The PM5 needs `STANDALONE=PM5MULTI`. Reopen this page after editing favourites in the [client](./Getting_Started_With_PM5.md#editing-favourites).

| ↑ / ↓ select a slot | Tap Left to assign | Hold Left for Setup |
| :---: | :---: | :---: |
| ![Slot 3 selected](../../img/pm5/fap-standalone-slots.png) | ![Assign slot 3 with its current mode highlighted](../../img/pm5/fap-standalone-assign.png) | ![Button layout with 15 slots highlighted](../../img/pm5/fap-standalone-layout.png) |

- In **Assign**, press **OK** to save. To clear a slot, choose **(empty)** on page 1 and confirm the slot number.
- In **Setup**, choose [1, 4 or 15 button slots](./Getting_Started_With_PM5.md#pm5-button-and-leds). **OK** applies the layout. **Back** cancels.
- **Right** opens **Modes**. Use **Left / Right** to change pages and **Back** to return to the slots.
- **OK** edits an empty slot or runs a filled one. While running, **OK** requests a stop. **Back** only ends the wait. If you see **Stop unconfirmed**, use the PM5 button.

## What doesn't (yet)

- `CMD_MAIN_CHIP_UNIQUEID` sometimes times out on its first attempt, so
  Hardware Status can be slow to load. The app's retry always recovers.
  Root cause open.

---

## Status / debugging

- `hw status` reports a **CEP (Flipper) link** line: `attached` /
  `not attached`.
- **Flipper side**: `./fbt cli` → `log debug`, then watch the
  `Proxmark5_COM` tag while the FAP runs.
- **PM5 side**: keep the normal button-side USB-C cable attached to a PC
  running the standard client at the same time as the Flipper is on CEP —
  `Dbprintf()` output in the new CEP code surfaces there as usual, regardless
  of what's happening over CEP.

---

## Notes

- CEP uses its own reply-routing flag (`g_reply_via_cep`).
- SPI bit-order/clock-phase settings are confirmed correct against real
  Flipper traffic (logic analyzer): MSB-first, mode 0, CS active-low.
- FAP-side: a short fast-poll window after sending a command, and blocking
  deep-sleep for the life of the RX thread (fixes unreliable reads on
  battery), both merged in the FAP's own repo.
- The FAP's idle poll bytes (`0xFFFF` length header, no data pending) are
  ignored and don't trigger an SPI resync.
