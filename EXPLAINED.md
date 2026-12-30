# jarsift in plain words

*A short explanation to be able to talk about this project without reading the code.*

**What it is.** A command-line tool, written in Rust, that opens a Java `.jar` file and reports
anything that looks like what malware does, together with the exact class and method.
It never runs the file. It only reads it.

**Why it works.** A jar is just a zip of compiled Java classes. Compiled Java still contains
the names of every method it calls (like `Runtime.exec`, which starts a program) and every
piece of text it uses (like a file path or a URL). So you can tell what code *would* do
by reading those names, without running it.

**How it works, in four steps.**

1. Unzip the jar in memory (and any jar hidden inside it).
2. Read each class file: the list of names and texts it uses, and its methods.
3. Go through each method's instructions and note which method it calls and which text it
   uses. That is how each finding can say "this happens in method `fetch()`".
4. Compare against a list of rules: starting programs, loading code from bytes, network,
   browser and wallet files, Discord webhooks, startup folders, hidden or encrypted data,
   odd files inside the jar. Then check for *combinations* in one class, like "downloads
   something AND turns bytes into code". Combinations are the strongest signal.

**What I tested it on.**
- Eight small harmless programs I wrote, each copying one trick (a loader, a stealer
  look-alike that only prints paths, a hidden Base64 class, reflection, a nested jar, and so
  on). All are caught. No real malware was downloaded or run.
- Ten normal popular libraries, to measure false alarms. Libraries that legitimately start
  processes or ship native code (commons-exec, sqlite-jdbc, jna, byte-buddy) do get High
  findings, but none of them triggered a combination rule.

**What it is not.** Not an antivirus. It can be fooled by code that builds its strings at run
time or hides everything behind reflection and encryption. It tells you where to look, and a
person still decides.

**Talking points.**
- "It parses the class file format by hand, about 250 lines, no Java needed."
- "It follows each method's bytecode so findings point at the exact method."
- "Single findings are noisy, so the real signal is combinations in one class."
- "I measured false alarms on real libraries and wrote them down instead of hiding them."
