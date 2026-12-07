## 2026-12-07

Updated some build files to enable successfully build of unit tests with
Ninja

./core/src/js_norm/test/CMakeLists.txt
./core/src/service_inspectors/http_inspect/test/CMakeLists.txt

## 2026-11-18

- Merged with version 3.13.2.0 from https://github.com/snort3/snort3

commit fe29cbe7403acc0dd428065a69d8f29cc311c18e (HEAD -> master, tag: 3.13.2.0, origin/master, origin/HEAD)
Author: Priyanka Gurudev <prbg@cisco.com>
Date:   Thu Nov 5 10:45:14 2026 -0500

## 2026-10-26

Added #include <cerrno> to src/main/alt_signal_stack.h

## 2026-10-26

- Merged with version 3.12.4.0 from https://github.com/snort3/snort3

commit 705ecad300ecc903cb5518c816cdc97653948b2f (HEAD -> master, tag: 3.12.4.0, origin/master, origin/HEAD)
Author: Priyanka Gurudev <prbg@cisco.com>
Date:   Thu Jul 23 18:41:37 2026 -0400

## 2026-07-17

- Fixed compiler warning in src/time/clock_defs.h

## 2026-05-19

- Moved Trout code into src/trout_plugins
- Added the Trout plugins to the build system and plugin loading

## 2026-05-05

- Merged with version 3.12.2.0 from https://github.com/snort3/snort3

commit 14aeb09f5a0856812dbe08ead3c21f99e8860aa0 (tag: 3.12.2.0, upstream/master, origin/master, origin/HEAD, master)
Author: Priyanka Gurudev <prbg@cisco.com>
Date:   Thu Apr 23 14:38:57 2026 -0400

### The following changes were included:

- Modified src/log/text_log.cc

With Musl fdopen won't fail if the filehandle given isn't in use, using fcntl to check it (see: https://github.com/snort3/snort3/issues/444 )

- Modified DHCPInfoEvent class in src/pub_sub/dhcp_events.h
- Added src/pub_sub/dhcp_events.cc
- Modified src/pub_sub/CMakeLists.txt to add dhcp_events.cc to build

On clang rtti doesn't work for classes that are declared multiple times, in order to fix this DHCPInfoEvent is now exported and it's made into a class with an explicit destructor to ensure a shared (linked) object is created to make RTTI work


## 2026-05-04

- Copied version 3.10.0.0 from https://github.com/snort3/snort3 into our core/ folder:

commit 3e6506be558215cf6e69c3fe7d22fc7acdfe23c3 (HEAD, tag: 3.10.0.0)
Author: Priyanka Gurudev (prbg) <prbg@cisco.com>
Date:   Tue Nov 25 19:14:39 2025 +0000

- Modified src/log/text_log.cc

With Musl fdopen won't fail if the filehandle given isn't in use, using fcntl to check it (see: https://github.com/snort3/snort3/issues/444 )

- Modified DHCPInfoEvent class in src/pub_sub/dhcp_events.h
- Added src/pub_sub/dhcp_events.cc
- Modified src/pub_sub/CMakeLists.txt to add dhcp_events.cc to build

On clang rtti doesn't work for classes that are declared multiple times, in order to fix this DHCPInfoEvent is now exported and it's made into a class with an explicit destructor to ensure a shared (linked) object is created to make RTTI work
