//! The detection rules. Each rule is a plain table entry so it is easy to read,
//! argue about and extend.

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
        }
    }
}

/// Capability tags. A class that has several of them at once is more
/// suspicious than one with any single tag (see `COMBOS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Tag {
    Exec,
    Network,
    LoadCode,
    Native,
    Decode,
    Crypto,
    Secrets,
    Persist,
    Exfil,
}

pub struct CallRule {
    pub owner: &'static str,
    /// `None` matches any method of the owner class.
    pub name: Option<&'static str>,
    pub id: &'static str,
    pub severity: Severity,
    pub title: &'static str,
    pub tag: Option<Tag>,
}

const fn call(owner: &'static str, name: Option<&'static str>, id: &'static str, severity: Severity, title: &'static str, tag: Option<Tag>) -> CallRule {
    CallRule { owner, name, id, severity, title, tag }
}

use Severity::*;
use Tag::*;

pub const CALLS: &[CallRule] = &[
    call("java/lang/Runtime", Some("exec"), "exec.process", High, "Starts an external program", Some(Exec)),
    call("java/lang/ProcessBuilder", Some("start"), "exec.process", High, "Starts an external program", Some(Exec)),
    call("java/lang/ProcessBuilder", Some("<init>"), "exec.process", Medium, "Prepares an external program", Some(Exec)),
    call("java/lang/ClassLoader", Some("defineClass"), "code.define", High, "Turns raw bytes into a class at run time", Some(LoadCode)),
    call("java/security/SecureClassLoader", Some("defineClass"), "code.define", High, "Turns raw bytes into a class at run time", Some(LoadCode)),
    call("java/lang/invoke/MethodHandles$Lookup", Some("defineClass"), "code.define", High, "Turns raw bytes into a class at run time", Some(LoadCode)),
    call("java/lang/invoke/MethodHandles$Lookup", Some("defineHiddenClass"), "code.define", High, "Defines a hidden class from raw bytes", Some(LoadCode)),
    call("sun/misc/Unsafe", Some("defineClass"), "code.define", High, "Turns raw bytes into a class via Unsafe", Some(LoadCode)),
    call("sun/misc/Unsafe", Some("defineAnonymousClass"), "code.define", High, "Turns raw bytes into a class via Unsafe", Some(LoadCode)),
    call("java/net/URLClassLoader", Some("<init>"), "code.urlloader", Medium, "Creates a class loader that can load code from URLs or files", Some(LoadCode)),
    call("java/net/URLClassLoader", Some("newInstance"), "code.urlloader", Medium, "Creates a class loader that can load code from URLs or files", Some(LoadCode)),
    call("java/lang/System", Some("load"), "native.load", Medium, "Loads a native library from a path", Some(Native)),
    call("java/lang/System", Some("loadLibrary"), "native.load", Low, "Loads a native library", Some(Native)),
    call("java/lang/Runtime", Some("load"), "native.load", Medium, "Loads a native library from a path", Some(Native)),
    call("java/net/URL", Some("openConnection"), "net.http", Low, "Opens a network connection", Some(Network)),
    call("java/net/URL", Some("openStream"), "net.http", Low, "Downloads from a URL", Some(Network)),
    call("java/net/http/HttpClient", Some("send"), "net.http", Low, "Sends an HTTP request", Some(Network)),
    call("java/net/http/HttpClient", Some("sendAsync"), "net.http", Low, "Sends an HTTP request", Some(Network)),
    call("java/net/Socket", Some("<init>"), "net.socket", Low, "Opens a raw network socket", Some(Network)),
    call("java/net/DatagramSocket", Some("send"), "net.socket", Low, "Sends UDP packets", Some(Network)),
    call("java/util/Base64$Decoder", Some("decode"), "obf.decode", Info, "Decodes Base64 data", Some(Decode)),
    call("javax/crypto/Cipher", Some("doFinal"), "obf.crypto", Info, "Decrypts or encrypts data", Some(Crypto)),
    call("java/lang/reflect/Method", Some("invoke"), "reflect.invoke", Info, "Calls a method chosen at run time (reflection)", None),
    call("java/lang/instrument/Instrumentation", Some("addTransformer"), "agent.transform", Medium, "Registers a transformer that can rewrite other classes", None),
    call("java/lang/instrument/Instrumentation", Some("redefineClasses"), "agent.transform", Medium, "Rewrites already loaded classes", None),
    call("java/awt/Robot", Some("createScreenCapture"), "spy.screen", Medium, "Takes screenshots", Some(Secrets)),
    call("java/awt/datatransfer/Clipboard", Some("getContents"), "spy.clipboard", Low, "Reads the clipboard", Some(Secrets)),
];

pub struct StringRule {
    /// Matched case-insensitively against string constants, `\` and `/` treated alike.
    pub needle: &'static str,
    pub id: &'static str,
    pub severity: Severity,
    pub title: &'static str,
    pub tag: Option<Tag>,
}

const fn s(needle: &'static str, id: &'static str, severity: Severity, title: &'static str, tag: Option<Tag>) -> StringRule {
    StringRule { needle, id, severity, title, tag }
}

pub const STRINGS: &[StringRule] = &[
    // Places where browsers and chat apps keep login sessions and tokens.
    s("local storage/leveldb", "secrets.path", High, "Mentions a browser/app token store", Some(Secrets)),
    s("login data", "secrets.path", High, "Mentions the browser saved-password file", Some(Secrets)),
    s("user data/default/cookies", "secrets.path", High, "Mentions the browser cookie file", Some(Secrets)),
    s("network/cookies", "secrets.path", High, "Mentions the browser cookie file", Some(Secrets)),
    s("local state", "secrets.path", Medium, "Mentions the browser key file (Local State)", Some(Secrets)),
    s("cookies.sqlite", "secrets.path", High, "Mentions the Firefox cookie file", Some(Secrets)),
    s("logins.json", "secrets.path", High, "Mentions the Firefox saved-password file", Some(Secrets)),
    s("key4.db", "secrets.path", High, "Mentions the Firefox key database", Some(Secrets)),
    s("telegram desktop/tdata", "secrets.path", High, "Mentions the Telegram session folder", Some(Secrets)),
    s("wallet.dat", "secrets.path", High, "Mentions a cryptocurrency wallet file", Some(Secrets)),
    s("exodus/exodus.wallet", "secrets.path", High, "Mentions a cryptocurrency wallet folder", Some(Secrets)),
    s(".ssh/id_", "secrets.path", High, "Mentions an SSH private key", Some(Secrets)),
    s(".aws/credentials", "secrets.path", High, "Mentions cloud credentials", Some(Secrets)),
    s("discord/local storage", "secrets.path", High, "Mentions the Discord token store", Some(Secrets)),
    s("dpapi", "secrets.dpapi", Medium, "Mentions Windows DPAPI (used to decrypt saved browser secrets)", Some(Secrets)),
    s("cryptunprotectdata", "secrets.dpapi", High, "Calls into Windows secret decryption", Some(Secrets)),
    // Where stolen data typically goes.
    s("discord.com/api/webhooks", "exfil.webhook", High, "Contains a Discord webhook URL (common drop for stolen data)", Some(Exfil)),
    s("discordapp.com/api/webhooks", "exfil.webhook", High, "Contains a Discord webhook URL (common drop for stolen data)", Some(Exfil)),
    s("api.telegram.org/bot", "exfil.telegram", High, "Contains a Telegram bot API URL", Some(Exfil)),
    s("pastebin.com/raw", "net.paste", Medium, "Fetches from a paste site (common for second-stage code)", Some(Network)),
    s("ngrok", "net.tunnel", Medium, "Mentions a tunnelling service", Some(Network)),
    // Surviving a reboot.
    s("start menu/programs/startup", "persist.startup", High, "Mentions the Windows Startup folder", Some(Persist)),
    s("currentversion/run", "persist.registry", High, "Mentions the Windows Run registry key", Some(Persist)),
    s("schtasks", "persist.task", High, "Mentions Windows scheduled tasks", Some(Persist)),
    s("library/launchagents", "persist.launchagent", High, "Mentions macOS LaunchAgents", Some(Persist)),
    s("crontab", "persist.cron", Medium, "Mentions cron", Some(Persist)),
    s(".config/autostart", "persist.autostart", Medium, "Mentions the Linux autostart folder", Some(Persist)),
    // Shells and scripting hosts.
    s("powershell", "exec.shell", Medium, "Mentions PowerShell", Some(Exec)),
    s("cmd.exe", "exec.shell", Medium, "Mentions cmd.exe", Some(Exec)),
    s("/bin/sh", "exec.shell", Low, "Mentions a Unix shell", Some(Exec)),
    s("/bin/bash", "exec.shell", Low, "Mentions a Unix shell", Some(Exec)),
    // Dangerous APIs named as text: a sign they are reached through reflection.
    s("java.lang.runtime", "reflect.hidden", Medium, "Names java.lang.Runtime as text (reflection?)", Some(Exec)),
    s("java.lang.processbuilder", "reflect.hidden", Medium, "Names ProcessBuilder as text (reflection?)", Some(Exec)),
    s("defineclass", "reflect.hidden", Medium, "Names defineClass as text (reflection?)", Some(LoadCode)),
];

pub struct Combo {
    pub all: &'static [Tag],
    pub id: &'static str,
    pub severity: Severity,
    pub title: &'static str,
}

/// Capabilities that are ordinary alone but alarming together in one class.
pub const COMBOS: &[Combo] = &[
    Combo { all: &[Network, LoadCode], id: "combo.download-and-run", severity: High, title: "Can download code and load it (loader / dropper pattern)" },
    Combo { all: &[Decode, LoadCode], id: "combo.hidden-class", severity: High, title: "Decodes data and turns it into a class (hidden payload pattern)" },
    Combo { all: &[Crypto, LoadCode], id: "combo.hidden-class", severity: High, title: "Decrypts data and turns it into a class (hidden payload pattern)" },
    Combo { all: &[Network, Exec], id: "combo.download-and-exec", severity: High, title: "Has network access and starts programs" },
    Combo { all: &[Secrets, Network], id: "combo.steal", severity: High, title: "Touches secret stores and has network access (stealer pattern)" },
    Combo { all: &[Secrets, Exfil], id: "combo.steal", severity: High, title: "Touches secret stores and has a data drop URL (stealer pattern)" },
];
