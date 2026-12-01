# What the workstation actually does

This page describes the software in plain words: what it measures, what it refuses,
and what a human still has to do. It is written to be read before an investigation,
not after.

## One paragraph

UIIICRDE is a workstation for looking at evidence. You put files in a case — a photo,
a PDF, a statement, a spreadsheet, an audio clip — and it measures them, hashes them,
records who touched them and when, and writes down what it found. It never guesses
silently: every statement is labelled as a **direct measurement**, an **external
record** (with the URL and time it was fetched) or a **model hypothesis** (a guess, and
it says so). It runs on your machine. It sends nothing anywhere unless you turn live
retrieval on for that session and supply a key for the source you want.

## The three rules

1. **Local by default.** Uploads, hashing, decoding, measurement and reporting happen
   on this device. There is no account, no sync and no telemetry.
2. **Nothing is stated without a tier.** "The frame is 4032 x 3024" is a measurement.
   "The sun was 14 degrees above the horizon at that coordinate" is arithmetic on a
   measurement. "This is a window wall" is a hypothesis, and is marked as one.
3. **The tool does not decide who someone is.** See *What it refuses* below.

## The hard case: one photograph, almost nothing else

This is the situation the deep-evidence modules were built for. A photo shows a person
in a dark room, a strip of daylight through a window, and some objects. Here is what
the workstation does with it, in order, and what each step really produces.

1. **Open the pixels.** Baseline JPEG and PNG are decoded in-tree, not just read for
   metadata. A 12-megapixel phone photo becomes about 36 million measured colour
   values. (`SceneCensus`, module 62.)
2. **Measure the exposure.** Mean and median luminance, the 2nd and 98th percentile,
   how much of the frame is below 32/255, how many pixels are clipped at black or
   white, how many distinct levels survive. This answers a practical question: *is
   there detail in the shadows that the screen is hiding, and would a lift recover
   it?* A photo that is 60% deep shadow gets a finding that says so, with the number.
3. **Measure focus and noise.** Laplacian variance and a high-pass noise estimate.
   This separates a soft lens from a small sensor struggling in low light, which
   matters when someone claims a frame is blurred to hide an object.
4. **Read the palette and the zones.** A deterministic eight-colour palette, the
   dominant colour family in the top, middle and bottom third, the share of pixels in
   the standard YCbCr skin-tone box, and a gray-world white-balance estimate that
   suggests tungsten, daylight or fluorescent light. (`PaletteWeave`, module 64.)
   This is colour measurement. It is not face detection, and it does not tell you who
   the person is.
5. **Measure the window and the room geometry.** Near-vertical and near-horizontal
   lines, their spacing and regularity (a pane grid has a pitch), the bright
   low-saturation band at the top of the frame (sky or daylight through glass), the
   strongest horizontal brightness step (a sill, a horizon, a table edge), and
   left-right symmetry. (`GlazingGrid`, module 65.)
6. **Put the sun where it belongs.** With GPS and a timestamp from EXIF — or supplied
   by the analyst — the NOAA solar position gives the sun's elevation and azimuth at
   that place and moment, the daylight phase, and the length of shadow a 1 m object
   would cast. If the analyst measures the shadow in the frame, the module compares
   direction and length against the computed sun and says whether they agree.
   (`SolarLock`, module 63.)
7. **Invert that into a latitude band.** Shadow length alone gives a sun elevation;
   with the date, that elevation is only reachable inside a band of latitudes. The
   module prints the band, with the honest confidence of a single physical clue.
8. **Check the file's history.** JPEG quantisation tables and their fingerprint, scan
   count, embedded thumbnail, metadata bytes, EXIF dimensions against decoded
   dimensions, the Software tag, and the strength of the 8-pixel block grid. Together
   these say whether the frame was resized, re-saved, or assembled after capture.
   (`SpliceTrace`, module 66.)
9. **Look for cameras that could see the same street.** With a key for a public camera
   index — Windy, OpenWebcamDB or OpenEye — the module asks for cameras within a
   radius of the point and returns titled, dated results with their source URL. With
   no key it says so, and produces the map links and the frame's perceptual hash so
   the manual reverse-image step is fast and reproducible. (`CameraHunt`, module 67.)
   Only public, published camera sources are used. Private or unsecured cameras are
   not indexed and are not contacted.
10. **Order the case in time.** EXIF capture time, EXIF last-write time, PDF
    CreationDate and ModDate, and dates encoded in file names are normalised to UTC,
    sorted, and checked against each other. Two clocks on the same file that disagree
    by more than two seconds become a flagged contradiction. (`ChronoWeave`, module 71.)

What none of that does is name the person. It gives an analyst a measured scene, a
time window, a light direction, a compression history and a set of places to look
next — every one of which can be challenged and re-checked in court.

## Documents, text and media

- **PDF**: page count, text layer, producer and dates. Scanned pages with no text
  layer are reported as such rather than silently producing nothing.
- **Text and statements**: emails, URLs, domains, IP addresses, wallet addresses,
  onion addresses, SSH keys, PEM blocks, Telegram bot tokens and JavaScript endpoints
  are extracted and classified by type.
- **Onion addresses**: validated offline against the v3 checksum. A mistyped address
  is caught before anyone wastes a warrant on it. (`OnionSeal`, module 69.)
- **Query building**: an indicator becomes a fixed set of reproducible search queries
  across public surfaces, with the exact URL recorded. (`DorkForge`, module 70.)
- **Audio**: sample rate, channels, spectral peaks, ENF hum around 50/60 Hz, reverb
  time and Doppler speed from tracked tones.
- **Video and anything else**: handed to installed laboratory tools, with the tool
  name, exit code and SHA-256 of its output recorded. (`LabBench`, module 68, and the
  bridge in `src/tools/`.)

## Connections

`docs/PROVIDERS.md` is the complete list: 63 sources, what each is for, the
environment variable its key belongs in, roughly what it costs, and whether this build
already contains the adapter. Nothing is contacted until live retrieval is switched on
for the session.

Keys are stored in the local vault (DPAPI on Windows, ChaCha20-HMAC on Linux) and are
never returned by the interface, never written to a case, and never included in a
report.

## What it refuses

These are not settings that can be turned on. They are absent from the code, and the
five hard-locked modules return HTTP 423 at the request boundary.

- **No face recognition and no person resolution.** The workstation will not match a
  face to an identity, will not build a profile of a private individual from an email,
  a phone number or a photo, and does not include people-search or data-broker sources.
- **No breach-dump searching.** Credential corpora are not included or queried.
- **No dark-web crawling.** .onion addresses are validated; no Tor client, crawler or
  hidden-service connection exists in this build.
- **No credential attacks.** No password spraying, no login attempts, no IMSI catchers,
  no covert presence probing. Modules 17, 22, 35, 43 and 46 are compiled as locked.
- **No bypassing access controls.** Nothing here defeats authentication, DRM or a
  private camera feed. Public means published as public.
- **No silent conclusions.** A module that lacks a corpus, a model or a key reports the
  gap instead of inventing a result.

## Reading a finding

| Tier | Meaning | What you can do with it |
|---|---|---|
| `DIRECT` | Measured on this machine from the evidence itself | Quote the number; it is reproducible |
| `EXTERNAL` | Retrieved from a named source, with URL and UTC time | Verify by re-fetching; cite it |
| `HYPOTHESIS` | An interpretation, often with a confidence value | Treat as a lead, never as a fact |

## Limits worth knowing

- A photograph has no scale until something of known size is in it. Distances in
  pixels are exact; distances in metres are not.
- Object naming ("a heater", "a brand logo") needs a vision model. Without one the
  workstation measures colour, edges and light and says nothing about what the object
  is. With a vision key, the model's description is stored as a `HYPOTHESIS` with the
  model named in the audit log.
- EXIF timestamps are a camera clock, not a fact. The workstation treats them as UTC
  and flags the assumption in the finding.
- A shadow reading is one clue. It narrows a latitude band; it does not give an address.

## The model, and the only model

There is exactly one model provider in this build: **Venice**. One key, one endpoint, one bill.

Vision is not a separate service. When module 72 (`VisionDesk`) runs, it sends the photograph inside the
same `chat/completions` request the chat investigator already uses, as a base64 `image_url` block, and asks
for a fixed JSON inventory: room type, objects, clothing (colour and material only, never a person), window
construction, view through the opening, light direction and quality, visible text and brands, and what the
model is unsure about. The prompt forbids identifying or naming anyone, and the answer is stored as one
`MODEL_HYPOTHESIS` finding per section with the model name, the prompt version and the raw text attached.

What that buys you: a second pair of eyes that never gets tired and never claims certainty, on a photo where
you have nothing else. What it does not buy you: a measurement. If the model says "radiator, white, under the
window", that is a lead to check against the pixel census and your own eyes, not a fact. If it says "the
person appears to be a woman in her twenties", the workstation drops that sentence — the prompt asks for
clothing, posture and activity only — and the refusal is enforced again in `docs/CAPABILITIES.md` and in the
governance layer.

Vision costs money per call. Module 72 is `PARTIAL` for that reason: it needs an armed session, a key and a
network, and it fails with a plain message when any of the three is missing. No other module needs a model.
