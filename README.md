## Documentation

This is a header-only library, as such most of its functional documentation is contained within the "header section" of the
source code in the form of comments. It is highly recommended that you read said documentation before using this library.

## Features

The lonesha256 library provides portable sha256 hashing in C. Its features include:

- No hard dependencies besides the standard library, making it fully portable
- Avoids endianness issues by relying entirely on endian-agnostic operations
- Simple one-shot buffer hashing in a single function without initialization
- Incremental streaming API (`lonesha256_init`, `lonesha256_update`, `lonesha256_final`) for hashing data without holding it all in memory
- Optional `<stdio.h>` file and stream hashing (`lonesha256_file`, `lonesha256_fh`) enabled via `#define LONESHA256_STDIO`

## Attribution

You are not required to give attribution when using this library. If you want to give attribution anyway, either link to
this repository, [my website](https://www.slopegames.com/), or credit me as [BareRose](https://github.com/BareRose).
If you want to support me financially, consider giving to my [Patreon](https://www.patreon.com/slopegames).

## License

Licensed under CC0 aka the most lawyer-friendly way of spelling "public domain".
