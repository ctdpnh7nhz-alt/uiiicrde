# Test fixtures

`baseline-128.jpg` is a 128x128 baseline JPEG from the Pillow project's test-image
collection (`Tests/images/hopper.jpg`), used upstream to exercise JPEG decoders.
It is vendored here only so `test_image_codec.cpp` can prove that the in-tree
decoder produces real luminance structure. Pillow's test images are distributed
under the PIL Software License (MIT-CMU style); the file is unmodified.

No other binary fixtures are vendored: the PNG used by the tests is assembled at
run time from a stored zlib stream, so its expected pixel values are exact, and
the .onion address used by the address tests is derived inside the test from a
fixed public key.
