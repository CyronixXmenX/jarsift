# jarsift

**Look inside a Java `.jar` before you run it.** jarsift reads the bytecode and tells you
which class and method would start programs, load downloaded code, touch browser or wallet
files, or hide data, without ever executing the file.

Add-ons, plugins and "free tools" are often shipped as jars. A malicious one usually has to do
a few specific things: fetch a second stage, turn bytes into a class, start a process, read
where browsers keep sessions, send the result somewhere. Those actions show up in the class
files as calls and string constants, so they can be found by reading, not running.

```
$ jarsift samples/out/loader.jar
== samples/out/loader.jar
  HIGH    Turns raw bytes into a class at run time  [code.define]
          at loader/Loader.class  loader/Loader.fetch()Ljava/lang/Class;
          calls loader/Loader.defineClass
  HIGH    Can download code and load it (loader / dropper pattern)  [combo.download-and-run]
          at loader/Loader.class  loader/Loader
          java/net/URL.openStream + loader/Loader.defineClass
  LOW     Downloads from a URL  [net.http]
          at loader/Loader.class  loader/Loader.fetch()Ljava/lang/Class;
          calls java/net/URL.openStream
  -- 2 high, 0 medium, 1 low, 0 info | 1 classes, 2 entries scanned
  -- suspicious combination of behaviours in one class (combo.download-and-run). Review before running.
```

## Usage

```
cargo build --release
./target/release/jarsift [--json] [--min info|low|medium|high] file.jar [more.jar ...]
```

Exit code: `0` nothing at or above `--min` (default `low`), `1` findings, `2` a file could not be read.
`--json` prints one object per file, for scripts and CI.

## What it looks for

| Area | Examples | Rule ids |
|---|---|---|
| Starting programs | `Runtime.exec`, `ProcessBuilder.start`, `cmd.exe`, `powershell` | `exec.*` |
| Loading code at run time | `defineClass` (also when inherited by a custom loader), `defineHiddenClass`, `Unsafe.defineClass`, `URLClassLoader` | `code.*` |
| Network | `URL.openStream`, `HttpClient.send`, raw sockets, URLs with a bare IP, paste sites | `net.*` |
| Secrets | browser token/cookie/password stores, Telegram session, wallets, SSH keys, cloud credentials, DPAPI | `secrets.*` |
| Exfiltration | Discord webhooks, Telegram bot API | `exfil.*` |
| Persistence | Startup folder, `Run` registry key, `schtasks`, LaunchAgents, cron, autostart | `persist.*` |
| Hiding | long random-looking strings, Base64/hex text that is a whole class file, dangerous API names written as text (reflection) | `obf.*`, `reflect.hidden` |
| Packaging | nested jars (scanned recursively), `.class` files that aren't class files, class files renamed as data, random-looking blobs, bundled DLLs/EXEs/scripts, Java agent manifests | `jar.*`, `agent.*` |

Single signals are often harmless. The strongest findings are **combinations inside one
class** (`combo.*`): network + code loading, decoding + code loading, secret stores + network or
a drop URL, network + starting programs.

Every rule is one line in [`src/rules.rs`](src/rules.rs), so it is easy to read and extend.

## How it works

1. Open the jar as a zip. Entries over 64 MB are skipped (zip bomb guard); nested archives are
   opened up to 4 levels deep.
2. Parse each class file by hand ([`src/classfile.rs`](src/classfile.rs), about 250 lines):
   constant pool, class name, superclass and methods.
3. Walk each method's bytecode instruction by instruction and record what every
   `invoke*` and `ldc` instruction points at. That gives *method X calls Y* and
   *method X uses string S*, so each finding can name the method.
4. Constant pool entries that no instruction uses directly (method references in lambdas,
   constants stored in fields, string concatenation recipes) are still checked and reported
   at class level.
5. Match calls and strings against the rule tables, tag each class with the capabilities it
   has, then report combinations.

Corrupted or deliberately malformed class files produce a `class.malformed` finding, never a
crash; a unit test throws ~2,000 corrupted class files at the parser.

## Results

### Test samples

`samples/src` holds small, harmless Java programs that each imitate one technique (nothing
reaches a real host, every command is `echo`, the webhook is fake). `samples/build-samples.sh`
compiles them into `samples/out/`. The tests (`cargo test`) only scan those jars; nothing is run.

| Sample | Imitates | Found |
|---|---|---|
| `clean` | normal code | nothing |
| `loader` | download + `defineClass` | `code.define`, `combo.download-and-run` |
| `runner` | `ProcessBuilder` | `exec.process` |
| `lookalike` | stealer paths + webhook | `secrets.path`, `exfil.webhook`, `combo.steal` |
| `hidden` | class carried as Base64, decoded and defined | `obf.embedded-class`, `combo.hidden-class` |
| `reflect` | `Runtime.exec` via reflection | `reflect.hidden` (Medium only) |
| `lambda` | `Runtime::exec` method reference | `exec.process` |
| `tricks` | nested jar, fake `.class`, renamed class, random blob, agent manifest | all five |

### False alarms on real libraries

Ten popular, legitimate libraries from Maven Central (default `--min low`):

| Library | High | Medium | Low | Combos | Time |
|---|---|---|---|---|---|
| asm 9.7.1 | 0 | 0 | 0 | 0 | 8 ms |
| gson 2.10.1 | 0 | 0 | 0 | 0 | 13 ms |
| slf4j-api 2.0.13 | 0 | 0 | 0 | 0 | 6 ms |
| okhttp 4.12.0 | 0 | 0 | 1 | 0 | 27 ms |
| jackson-databind 2.18.2 | 0 | 0 | 1 | 0 | 52 ms |
| guava 33.3.1 | 0 | 1 | 1 | 0 | 97 ms |
| commons-exec 1.3 | 2 | 0 | 0 | 0 | 6 ms |
| jna 5.15.0 | 1 | 5 | 26 | 0 | 33 ms |
| sqlite-jdbc 3.47.1.0 | 3 | 5 | 26 | 0 | 151 ms |
| byte-buddy 1.15.10 | 4 | 30 | 2 | 0 | 238 ms |

Read this honestly: **a High finding alone does not mean malware.** commons-exec exists to
start processes, sqlite-jdbc runs a system command to detect the CPU type and ships native DLLs, byte-buddy
generates classes for a living. What the tool gives you is *where to look*. In these ten
libraries no combination rule fired; in the malicious-pattern samples, every one did.

## Limits

- **Not an antivirus.** No signatures, no reputation, no sandbox. It finds behaviour patterns
  and will miss anything that avoids them.
- **Strings built at run time are invisible** (char arrays, XOR loops, custom decryption).
  It flags the decoder or the random-looking data when it can, not the hidden text.
- **Obfuscators** that rename everything and route calls through reflection reduce findings to
  `reflect.*` and `obf.*` hints.
- **Inheritance is one level deep**: a class that extends a JDK class loader is handled, a chain
  of custom loaders is not.
- **Combinations are per class**, so behaviour split across classes shows up only as separate
  single findings.
- **Encrypted classes** are detected as "not a class file", not decrypted.
- Kotlin, Scala and other JVM languages compile to the same bytecode and work, but the rules
  were written with Java libraries in mind.

## License

MIT
