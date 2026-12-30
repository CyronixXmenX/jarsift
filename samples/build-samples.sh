#!/usr/bin/env bash
# Builds the harmless test jars in samples/out. Needs a JDK (javac, jar).
# None of these samples is ever run by the tests; jarsift only reads them.
set -euo pipefail
cd "$(dirname "$0")"
rm -rf build out && mkdir -p build/classes out
javac -d build/classes src/clean/Hello.java

# hidden: a class that carries another class as a Base64 string and defines it.
B64=$(base64 -w0 build/classes/clean/Hello.class)
mkdir -p build/gen/hidden
cat > build/gen/hidden/Hidden.java <<JAVA
package hidden;
import java.util.Base64;
/** Hidden payload pattern. The payload is just clean.Hello. */
public class Hidden extends ClassLoader {
    static final String BLOB = "$B64";
    public Class<?> unpack() {
        byte[] b = Base64.getDecoder().decode(BLOB);
        return defineClass(null, b, 0, b.length);
    }
}
JAVA
javac -d build/classes src/*/*.java build/gen/hidden/Hidden.java
C=build/classes

# One jar per behaviour.
for p in clean loader runner lookalike hidden reflect lambda; do
  jar --create --file "out/$p.jar" -C $C "$p"
done

# Packaging tricks, all in one jar:
#  - a nested jar (the runner sample inside)
#  - a class file renamed to look like data
#  - a ".class" file that is really random bytes (what an encrypted class looks like)
#  - a random-looking blob with an unknown extension
#  - a manifest that declares a Java agent
mkdir -p build/tricks/lib build/tricks/assets build/tricks/clean
cp out/runner.jar build/tricks/lib/helper.jar
cp $C/clean/Hello.class build/tricks/assets/config.dat
cp $C/clean/Hello.class build/tricks/clean/
head -c 2048 /dev/urandom > build/tricks/clean/Core.class
head -c 16384 /dev/urandom > build/tricks/assets/data.pak
printf 'Manifest-Version: 1.0\nPremain-Class: clean.Hello\n' > build/manifest.txt
jar --create --file out/tricks.jar --manifest build/manifest.txt -C build/tricks .
rm -rf build
ls -l out
