#include "scan.h"
#define CR SEV_CRITICAL
#define HI SEV_HIGH
#define ME SEV_MEDIUM
#define LO SEV_LOW

#define FIX_SQL "Use parameterized queries; never build SQL from strings."
#define FIX_CMD "Pass an argument list without a shell, and allow-list the values."
#define FIX_CODE "Do not evaluate data as code; use a parser or a dispatch table."
#define FIX_OBJ "Use a data-only format such as JSON, or a strict type allow-list."
#define FIX_PATH "Resolve the path and verify it stays inside the intended directory."
#define FIX_URL "Allow-list destination hosts and block internal addresses."
#define FIX_HASH "Use SHA-256 or better; for passwords use Argon2, bcrypt or scrypt."
#define FIX_CIPHER "Use AES-GCM or ChaCha20-Poly1305."
#define FIX_RAND "Use the platform's cryptographically secure random generator."
#define FIX_TLS "Keep certificate and host name verification enabled."
#define FIX_XXE "Disable DTDs and external entities on the parser."
#define FIX_REDIR "Redirect only to relative paths or allow-listed hosts."
#define SECRET_WORDS "(token|secret|passw|session|nonce|salt|otp|apikey|api_key|csrf)"

const Rule RULES[] = {
    /* ---- C and C++ ---- */
    {"C-GETS", L_NATIVE, K_CALL, "gets", 0, 0, NULL, 0, 242, CR, "gets() cannot limit input length", "Use fgets() with the buffer size."},
    {"C-STRCPY", L_NATIVE, K_ARG, "strcpy|strcat|stpcpy|wcscpy|wcscat|lstrcpy|lstrcat|_tcscpy", 1, F_BARE, NULL, X_SIZE, 120, HI, "Unbounded string copy", "Use a bounded copy such as snprintf() and check for truncation."},
    {"C-SPRINTF", L_NATIVE, K_CALL, "sprintf|vsprintf|wsprintf", 0, 0, "%[-0-9]*l?s", X_SIZE, 120, HI, "sprintf() with an unbounded %s", "Use snprintf() with the buffer size."},
    {"C-SCANF", L_NATIVE, K_CALL, "scanf|sscanf|fscanf", 0, 0, "%l?s", 0, 120, HI, "scanf() reads a string without a width", "Give %s a maximum width, e.g. %63s."},
    {"C-FORMAT", L_NATIVE, K_ARG, "printf|vprintf", 0, F_BARE, NULL, X_FMT, 134, HI, "Format string is not a literal", "Use a literal format: printf(\"%s\", value)."},
    {"C-FORMAT", L_NATIVE, K_ARG, "fprintf|vfprintf|sprintf|syslog|dprintf", 1, F_BARE, NULL, X_FMT, 134, HI, "Format string is not a literal", "Use a literal format: fprintf(f, \"%s\", value)."},
    {"C-FORMAT", L_NATIVE, K_ARG, "snprintf|vsnprintf", 2, F_BARE, NULL, X_FMT, 134, HI, "Format string is not a literal", "Use a literal format string."},
    {"C-SYSTEM", L_NATIVE, K_ARG, "system|popen|_popen|_wsystem", 0, F_BARE, NULL, X_CMD, 78, CR, "Shell command built at run time", "Use execve() or posix_spawn() with a fixed program and argument list."},
    {"C-EXEC", L_NATIVE, K_ARG, "execl|execlp|execle|execv|execvp|execve|ShellExecuteA|ShellExecuteW|WinExec|CreateProcessA|CreateProcessW", -1, F_TAINT, NULL, X_CMD, 78, HI, "User input reaches process execution", FIX_CMD},
    {"C-SIZE", L_NATIVE, K_ARG, "memcpy|memmove|memset|strncpy|strncat", 2, F_TAINT, NULL, X_SIZE, 787, HI, "Copy length comes from user input", "Validate the length against the destination size first."},
    {"C-ALLOC", L_NATIVE, K_ARG, "malloc|alloca|calloc|realloc|_alloca", -1, F_TAINT, NULL, X_SIZE, 190, ME, "Allocation size comes from user input", "Bound the size and check the arithmetic for overflow."},
    {"C-SQL", L_NATIVE, K_ARG, "sqlite3_exec|sqlite3_prepare_v2|sqlite3_prepare|mysql_query|mysql_real_query|PQexec|PQprepare", 1, 0, NULL, X_SQL, 89, CR, "SQL statement built from variables", FIX_SQL},
    {"C-PATH", L_NATIVE, K_ARG, "fopen|open|remove|unlink|opendir|freopen|rename|std.ifstream|std.ofstream", 0, F_TAINT, NULL, X_PATH, 22, HI, "File path comes from user input", FIX_PATH},
    {"C-TMPNAM", L_NATIVE, K_CALL, "tmpnam|mktemp|tempnam|_mktemp", 0, 0, NULL, 0, 377, ME, "Predictable temporary file name", "Use mkstemp() or tmpfile()."},
    {"C-ACCESS", L_NATIVE, K_CALL, "access", 0, 0, NULL, 0, 367, LO, "access() check can be raced", "Open the file and check the descriptor with fstat()."},
    {"C-HASH", L_NATIVE, K_CALL, "MD5|MD4|SHA1|MD5_Init|SHA1_Init|EVP_md5|EVP_sha1|EVP_md4", 0, 0, NULL, 0, 328, ME, "Weak hash function", FIX_HASH},
    {"C-CIPHER", L_NATIVE, K_CALL, "DES_ecb_encrypt|DES_ncbc_encrypt|DES_set_key|RC4|RC4_set_key|EVP_des_cbc|EVP_des_ecb|EVP_rc4|EVP_aes_128_ecb|EVP_aes_256_ecb|EVP_des_ede3_cbc", 0, 0, NULL, 0, 327, HI, "Weak cipher or mode", FIX_CIPHER},
    {"C-TLS", L_NATIVE, K_CALL, "SSL_CTX_set_verify|SSL_set_verify", 0, 0, "SSL_VERIFY_NONE", 0, 295, HI, "TLS certificate check disabled", FIX_TLS},
    {"C-TLS", L_NATIVE, K_CALL, "curl_easy_setopt", 0, 0, "CURLOPT_SSL_VERIFY(PEER|HOST) *, *(0|false)", 0, 295, HI, "TLS certificate check disabled", FIX_TLS},
    {"C-CHMOD", L_NATIVE, K_CALL, "chmod|fchmod|mkdir|open", 0, 0, "\\b0?777\\b|\\b0?666\\b", 0, 732, ME, "World-writable permissions", "Grant only the access that is needed, e.g. 0600."},
    {"C-RAND", L_NATIVE, K_LINE, NULL, 0, 0, "(?i)" SECRET_WORDS ".*\\brand(om)?\\(", 0, 338, ME, "Secret generated with a predictable RNG", FIX_RAND},

    /* ---- PHP ---- */
    {"PHP-SQL", L_PHP, K_ARG, "mysqli_query|mysqli_multi_query|pg_query|mysqli_real_query|pg_send_query|sqlsrv_query|odbc_exec", 1, 0, NULL, X_SQL, 89, CR, "SQL statement built from variables", FIX_SQL},
    {"PHP-SQL", L_PHP, K_ARG, "mysql_query|.query|.exec|.prepare|.multi_query|.whereRaw|.selectRaw|.orderByRaw|DB.raw|DB.select|DB.statement|.get_results|.get_var|.get_row", 0, 0, NULL, X_SQL, 89, CR, "SQL statement built from variables", FIX_SQL},
    {"PHP-CMD", L_PHP, K_ARG, "exec|shell_exec|system|passthru|popen|proc_open|pcntl_exec", 0, F_BARE, NULL, X_CMD, 78, CR, "Shell command built at run time", "Avoid the shell; otherwise wrap every argument in escapeshellarg()."},
    {"PHP-CMD", L_PHP, K_TICK, NULL, 0, 0, NULL, X_CMD, 78, CR, "Backtick command contains variables", "Avoid the shell; otherwise wrap every argument in escapeshellarg()."},
    {"PHP-EVAL", L_PHP, K_ARG, "eval|assert|create_function", -1, F_BARE, NULL, X_CODE, 95, CR, "Dynamic code evaluation", FIX_CODE},
    {"PHP-CALL", L_PHP, K_ARG, "call_user_func|call_user_func_array|array_map|ReflectionFunction", 0, F_TAINT, NULL, X_CODE, 470, CR, "User input selects the function to call", FIX_CODE},
    {"PHP-INCLUDE", L_PHP, K_STMT, "include|include_once|require|require_once", 0, F_TAINT, NULL, X_PATH, 98, CR, "File inclusion controlled by user input", "Map the input to a fixed list of files."},
    {"PHP-XSS", L_PHP, K_STMT, "echo|print|exit|die", 0, F_TAINT, NULL, X_HTML, 79, HI, "User input printed without HTML escaping", "Escape with htmlspecialchars($v, ENT_QUOTES)."},
    {"PHP-XSS", L_PHP, K_ARG, "printf|print_r|vprintf", -1, F_TAINT, NULL, X_HTML, 79, HI, "User input printed without HTML escaping", "Escape with htmlspecialchars($v, ENT_QUOTES)."},
    {"PHP-UNSERIALIZE", L_PHP, K_ARG, "unserialize", 0, F_BARE, NULL, X_OBJ, 502, HI, "Deserialization of untrusted data", "Use json_decode(), or pass ['allowed_classes' => false]."},
    {"PHP-PATH", L_PHP, K_ARG, "file_get_contents|fopen|readfile|file|unlink|file_put_contents|copy|rename|highlight_file|show_source|scandir|rmdir", -1, F_TAINT, NULL, X_PATH, 22, HI, "File path comes from user input", "Use basename() or verify realpath() stays inside the intended directory."},
    {"PHP-UPLOAD", L_PHP, K_ARG, "move_uploaded_file", 1, F_TAINT, NULL, X_PATH, 434, HI, "Upload stored under a client-chosen name", "Generate the name on the server and allow-list extensions."},
    {"PHP-SSRF", L_PHP, K_ARG, "curl_init|curl_setopt|fsockopen|get_headers", -1, F_TAINT, NULL, X_URL, 918, HI, "Server request to a user-supplied address", FIX_URL},
    {"PHP-REDIRECT", L_PHP, K_ARG, "header", 0, F_TAINT, NULL, X_URL, 601, ME, "User input in a response header or redirect", FIX_REDIR},
    {"PHP-EXTRACT", L_PHP, K_ARG, "extract|parse_str", 0, F_TAINT, NULL, X_CODE, 621, HI, "User input overwrites variables", "Read the expected keys explicitly."},
    {"PHP-HASH", L_PHP, K_CALL, "md5|sha1", 0, 0, NULL, 0, 328, ME, "Weak hash function", "For passwords use password_hash(); otherwise hash('sha256', ...)."},
    {"PHP-CIPHER", L_PHP, K_CALL, "openssl_encrypt|openssl_decrypt", 0, 0, "(?i)['\"](des|rc4|bf|[a-z0-9-]*ecb)", 0, 327, HI, "Weak cipher or mode", FIX_CIPHER},
    {"PHP-CIPHER", L_PHP, K_CALL, "mcrypt_encrypt|mcrypt_decrypt", 0, 0, NULL, 0, 327, HI, "mcrypt is abandoned and insecure", FIX_CIPHER},
    {"PHP-TLS", L_PHP, K_CALL, "curl_setopt", 0, 0, "(?i)CURLOPT_SSL_VERIFY(PEER|HOST) *, *(0|false)", 0, 295, HI, "TLS certificate check disabled", FIX_TLS},
    {"PHP-RAND", L_PHP, K_LINE, NULL, 0, 0, "(?i)" SECRET_WORDS ".*\\b(rand|mt_rand|uniqid)\\(", 0, 338, ME, "Secret generated with a predictable RNG", "Use random_bytes() or random_int()."},
    {"PHP-XXE", L_PHP, K_CALL, "*loadXML|simplexml_load_string|simplexml_load_file", 0, 0, "LIBXML_(NOENT|DTDLOAD)", 0, 611, HI, "XML parser expands external entities", "Remove LIBXML_NOENT and LIBXML_DTDLOAD."},
    {"PHP-DEBUG", L_PHP, K_CALL, "phpinfo", 0, 0, NULL, 0, 200, ME, "phpinfo() exposes server details", "Remove it."},

    /* ---- Python ---- */
    {"PY-SQL", L_PY, K_ARG, ".execute|.executemany|.executescript|.raw|.RawSQL|RawSQL|sqlalchemy.text|text", 0, 0, NULL, X_SQL, 89, CR, "SQL statement built from variables", FIX_SQL},
    {"PY-CMD", L_PY, K_ARG, "os.system|os.popen|commands.getoutput|subprocess.getoutput|subprocess.getstatusoutput|asyncio.create_subprocess_shell", 0, F_BARE, NULL, X_CMD, 78, CR, "Shell command built at run time", "Use subprocess.run([...]) without shell=True."},
    {"PY-SHELL", L_PY, K_CALL, "subprocess.run|subprocess.call|subprocess.Popen|subprocess.check_output|subprocess.check_call|Popen|check_output", 0, 0, "shell *= *True", X_CMD, 78, HI, "subprocess with shell=True", "Pass a list of arguments and drop shell=True."},
    {"PY-EXEC", L_PY, K_ARG, "subprocess.run|subprocess.call|subprocess.Popen|subprocess.check_output|subprocess.check_call|os.execv|os.execvp|os.spawnl", 0, F_TAINT, NULL, X_CMD, 78, HI, "User input reaches process execution", FIX_CMD},
    {"PY-EVAL", L_PY, K_ARG, "eval|exec|compile", 0, F_BARE, NULL, X_CODE, 95, CR, "Dynamic code evaluation", "Use ast.literal_eval() for data, or a dispatch table."},
    {"PY-PICKLE", L_PY, K_ARG, "pickle.loads|pickle.load|cPickle.loads|cPickle.load|dill.loads|dill.load|marshal.loads|shelve.open|jsonpickle.decode|joblib.load|pickle.Unpickler", 0, F_BARE, NULL, X_OBJ, 502, HI, "Deserialization of untrusted data", FIX_OBJ},
    {"PY-YAML", L_PY, K_CALL, "yaml.load|yaml.load_all", 0, 0, "!SafeLoader|BaseLoader", 0, 502, HI, "yaml.load() can build arbitrary objects", "Use yaml.safe_load()."},
    {"PY-YAML", L_PY, K_CALL, "yaml.unsafe_load|yaml.full_load", 0, 0, NULL, 0, 502, HI, "Unsafe YAML loader", "Use yaml.safe_load()."},
    {"PY-SSTI", L_PY, K_ARG, "render_template_string|jinja2.Template|Template|*from_string", 0, F_TAINT, NULL, X_CODE | X_HTML, 1336, CR, "User input used as a template", "Keep templates fixed and pass data as variables."},
    {"PY-XSS", L_PY, K_ARG, "Markup|mark_safe|HttpResponse|make_response|*SafeString", 0, F_TAINT, NULL, X_HTML, 79, HI, "User input sent without HTML escaping", "Render through an auto-escaping template."},
    {"PY-XSS", L_PY, K_STMT, "return", 0, F_TAINT, "<[a-zA-Z/]", X_HTML, 79, HI, "User input placed in HTML without escaping", "Render through an auto-escaping template or html.escape()."},
    {"PY-PATH", L_PY, K_ARG, "open|io.open|os.remove|os.unlink|shutil.rmtree|send_file|os.listdir|shutil.copy|FileResponse|os.rmdir", 0, F_TAINT, NULL, X_PATH, 22, HI, "File path comes from user input", FIX_PATH},
    {"PY-SSRF", L_PY, K_ARG, "requests.get|requests.post|requests.put|requests.delete|requests.head|requests.request|urllib.request.urlopen|urlopen|httpx.get|httpx.post|urllib.urlopen", -1, F_TAINT, NULL, X_URL, 918, HI, "Server request to a user-supplied address", FIX_URL},
    {"PY-REDIRECT", L_PY, K_ARG, "redirect|HttpResponseRedirect", 0, F_TAINT, NULL, X_URL, 601, ME, "Open redirect", FIX_REDIR},
    {"PY-TAR", L_PY, K_CALL, ".extractall", 0, 0, "!filter *=", 0, 22, ME, "Archive extraction may write outside the target", "For tar files pass filter='data'; for others check member paths."},
    {"PY-HASH", L_PY, K_CALL, "hashlib.md5|hashlib.sha1|md5.new|MD5.new|SHA1.new", 0, 0, "!usedforsecurity *= *False", 0, 328, ME, "Weak hash function", FIX_HASH},
    {"PY-CIPHER", L_PY, K_CALL, "DES.new|DES3.new|ARC4.new|Blowfish.new", 0, 0, NULL, 0, 327, HI, "Weak cipher", FIX_CIPHER},
    {"PY-CIPHER", L_PY, K_CALL, "AES.new|modes.ECB", 0, 0, "MODE_ECB|^$", 0, 327, HI, "ECB mode leaks plaintext structure", FIX_CIPHER},
    {"PY-TLS", L_PY, K_LINE, NULL, 0, 0, "\\bverify *= *False|_create_unverified_context|check_hostname *= *False|verify_mode *= *ssl\\.CERT_NONE", 0, 295, HI, "TLS certificate check disabled", FIX_TLS},
    {"PY-RAND", L_PY, K_LINE, NULL, 0, 0, "(?i)" SECRET_WORDS ".*\\brandom\\.(random|randint|choice|choices|randrange|sample|getrandbits)\\(", 0, 338, ME, "Secret generated with a predictable RNG", "Use the secrets module."},
    {"PY-TMP", L_PY, K_CALL, "tempfile.mktemp|os.tmpnam|os.tempnam", 0, 0, NULL, 0, 377, ME, "Predictable temporary file name", "Use tempfile.NamedTemporaryFile() or mkstemp()."},
    {"PY-DEBUG", L_PY, K_CALL, ".run", 0, 0, "debug *= *True", 0, 489, HI, "Flask debugger enabled: allows remote code execution", "Turn debug off outside development."},
    {"PY-XXE", L_PY, K_LINE, NULL, 0, 0, "resolve_entities *= *True|feature_external_ges *, *(True|1)", 0, 611, HI, "XML parser expands external entities", "Use defusedxml."},
    {"PY-CHMOD", L_PY, K_CALL, "os.chmod|os.mkdir|os.makedirs", 0, 0, "0o?777|0o?666|S_IWOTH", 0, 732, ME, "World-writable permissions", "Grant only the access that is needed."},

    /* ---- Java ---- */
    {"JAVA-SQL", L_JAVA, K_ARG, ".executeQuery|.executeUpdate|.execute|.executeLargeUpdate|.prepareStatement|.prepareCall|.createQuery|.createNativeQuery|.createSQLQuery|.addBatch|.queryForObject|.queryForList|.queryForMap|.queryForRowSet", 0, 0, NULL, X_SQL, 89, CR, "SQL statement built from variables", "Use PreparedStatement with ? placeholders."},
    {"JAVA-CMD", L_JAVA, K_ARG, ".exec", 0, 0, NULL, X_CMD, 78, CR, "OS command built from variables", FIX_CMD},
    {"JAVA-CMD", L_JAVA, K_ARG, "ProcessBuilder|.command", -1, F_TAINT, NULL, X_CMD, 78, CR, "User input reaches process execution", FIX_CMD},
    {"JAVA-DESERIALIZE", L_JAVA, K_CALL, ".readObject|.readUnshared", 0, 0, "^\\s*$", 0, 502, HI, "Native Java deserialization", "Set an ObjectInputFilter allow-list, or use a data-only format."},
    {"JAVA-DESERIALIZE", L_JAVA, K_CALL, "XMLDecoder|.enableDefaultTyping|XStream", 0, 0, NULL, 0, 502, HI, "Deserializer can create arbitrary types", FIX_OBJ},
    {"JAVA-YAML", L_JAVA, K_CALL, "Yaml", 0, 0, "!SafeConstructor", 0, 502, ME, "SnakeYAML without SafeConstructor", "Use new Yaml(new SafeConstructor(new LoaderOptions()))."},
    {"JAVA-PATH", L_JAVA, K_ARG, "File|FileInputStream|FileOutputStream|FileReader|FileWriter|Paths.get|Path.of|RandomAccessFile", -1, F_TAINT, NULL, X_PATH, 22, HI, "File path comes from user input", FIX_PATH},
    {"JAVA-XSS", L_JAVA, K_ARG, ".println|.print|.write|.printf|.append", -1, F_TAINT, NULL, X_HTML, 79, HI, "User input written to the response without escaping", "Encode with OWASP Java Encoder: Encode.forHtml()."},
    {"JAVA-XSS", L_JAVA, K_STMT, "jsp_echo", 0, F_TAINT, NULL, X_HTML, 79, HI, "User input printed in JSP without escaping", "Use <c:out> or fn:escapeXml()."},
    {"JAVA-SSRF", L_JAVA, K_ARG, "URL|URI|URI.create|.getForObject|.getForEntity|HttpGet|HttpPost", 0, F_TAINT, NULL, X_URL, 918, HI, "Server request to a user-supplied address", FIX_URL},
    {"JAVA-REDIRECT", L_JAVA, K_ARG, ".sendRedirect", 0, F_TAINT, NULL, X_URL, 601, ME, "Open redirect", FIX_REDIR},
    {"JAVA-EVAL", L_JAVA, K_ARG, ".eval|.parseExpression|Ognl.getValue|.evaluate", 0, F_TAINT, NULL, X_CODE, 94, CR, "User input evaluated as code", FIX_CODE},
    {"JAVA-JNDI", L_JAVA, K_ARG, ".lookup|InitialContext.doLookup", 0, F_TAINT, NULL, X_CODE, 74, CR, "JNDI lookup of user input", "Never pass user input to lookup(); allow-list names."},
    {"JAVA-REFLECT", L_JAVA, K_ARG, "Class.forName|.loadClass", 0, F_TAINT, NULL, X_CODE, 470, HI, "User input selects the class to load", "Map the input to a fixed list of classes."},
    {"JAVA-XXE", L_JAVA, K_CALL, "DocumentBuilderFactory.newInstance|SAXParserFactory.newInstance|XMLInputFactory.newInstance|XMLInputFactory.newFactory|SAXReader|SAXBuilder|TransformerFactory.newInstance", 0, 0, NULL, 0, 611, HI, "XML parser allows external entities by default", FIX_XXE},
    {"JAVA-HASH", L_JAVA, K_CALL, "MessageDigest.getInstance", 0, 0, "(?i)\"(md[245]|sha-?1)\"", 0, 328, ME, "Weak hash function", FIX_HASH},
    {"JAVA-HASH", L_JAVA, K_CALL, "DigestUtils.md5Hex|DigestUtils.sha1Hex|DigestUtils.md5|DigestUtils.sha1", 0, 0, NULL, 0, 328, ME, "Weak hash function", FIX_HASH},
    {"JAVA-CIPHER", L_JAVA, K_CALL, "Cipher.getInstance", 0, 0, "(?i)\"(des|desede|rc[24]|arcfour|blowfish)|/ecb/|\"aes\"", 0, 327, HI, "Weak cipher or mode", "Use AES/GCM/NoPadding."},
    {"JAVA-RAND", L_JAVA, K_LINE, NULL, 0, 0, "(?i)" SECRET_WORDS ".*(new Random\\(|Math\\.random\\()", 0, 338, ME, "Secret generated with a predictable RNG", "Use SecureRandom."},
    {"JAVA-TLS", L_JAVA, K_LINE, NULL, 0, 0, "ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|TrustAllStrategy|void checkServerTrusted\\([^)]*\\)[^{]*\\{ *\\}", 0, 295, HI, "TLS certificate check disabled", FIX_TLS},

    /* ---- .NET (C# and VB.NET) ---- */
    {"NET-SQL", L_NET, K_ARG, "SqlCommand|MySqlCommand|NpgsqlCommand|OleDbCommand|OracleCommand|SqliteCommand|SQLiteCommand|OdbcCommand|SqlDataAdapter|.FromSqlRaw|.ExecuteSqlRaw|.ExecuteSqlCommand|.SqlQuery|.ExecuteSqlRawAsync|.SqlQueryRaw", 0, 0, NULL, X_SQL, 89, CR, "SQL statement built from variables", "Use SqlParameter, or FromSqlInterpolated with EF Core."},
    {"NET-SQL", L_NET, K_ARG, ".Query|.QueryAsync|.QueryFirst|.QueryFirstOrDefault|.ExecuteAsync", 0, 0, NULL, X_SQL, 89, CR, "SQL statement built from variables", FIX_SQL},
    {"NET-SQL", L_NET, K_SET, "*CommandText", 0, 0, NULL, X_SQL, 89, CR, "SQL statement built from variables", "Use SqlParameter."},
    {"NET-CMD", L_NET, K_ARG, "Process.Start|ProcessStartInfo|Shell", -1, 0, NULL, X_CMD, 78, CR, "OS command built from variables", "Use ProcessStartInfo.ArgumentList with UseShellExecute=false."},
    {"NET-CMD", L_NET, K_SET, "*Arguments|*FileName", 0, F_TAINT, NULL, X_CMD, 78, CR, "User input reaches process execution", "Use ProcessStartInfo.ArgumentList with allow-listed values."},
    {"NET-DESERIALIZE", L_NET, K_CALL, "BinaryFormatter|NetDataContractSerializer|SoapFormatter|LosFormatter|ObjectStateFormatter|JavaScriptSerializer", 0, 0, "!^\\s*this", 0, 502, HI, "Unsafe .NET deserializer", "Use System.Text.Json."},
    {"NET-DESERIALIZE", L_NET, K_LINE, NULL, 0, 0, "TypeNameHandling *= *TypeNameHandling\\.(All|Auto|Objects|Arrays)", 0, 502, HI, "Json.NET resolves attacker-chosen types", "Use TypeNameHandling.None."},
    {"NET-PATH", L_NET, K_ARG, "File.ReadAllText|File.ReadAllBytes|File.Open|File.OpenRead|File.WriteAllText|File.WriteAllBytes|File.Delete|File.ReadAllLines|FileStream|StreamReader|StreamWriter|PhysicalFile|Directory.GetFiles|Directory.Delete", 0, F_TAINT, NULL, X_PATH, 22, HI, "File path comes from user input", FIX_PATH},
    {"NET-XSS", L_NET, K_ARG, "Response.Write|Html.Raw|HtmlString|MvcHtmlString|MarkupString|Content", 0, F_TAINT, NULL, X_HTML, 79, HI, "User input sent without HTML escaping", "Encode with HtmlEncoder.Default.Encode()."},
    {"NET-XSS", L_NET, K_SET, "*InnerHtml|*InnerHTML", 0, F_TAINT, NULL, X_HTML, 79, HI, "User input sent without HTML escaping", "Encode with HtmlEncoder.Default.Encode()."},
    {"NET-SSRF", L_NET, K_ARG, ".GetAsync|.PostAsync|.GetStringAsync|WebRequest.Create|.DownloadString|.DownloadFile|.GetStreamAsync|HttpRequestMessage", -1, F_TAINT, NULL, X_URL, 918, HI, "Server request to a user-supplied address", FIX_URL},
    {"NET-REDIRECT", L_NET, K_ARG, "Redirect|RedirectPermanent|Response.Redirect", 0, F_TAINT, NULL, X_URL, 601, ME, "Open redirect", "Use LocalRedirect() or Url.IsLocalUrl()."},
    {"NET-XXE", L_NET, K_LINE, NULL, 0, 0, "DtdProcessing *= *DtdProcessing\\.Parse|XmlResolver *= *new XmlUrlResolver|ProhibitDtd *= *false", 0, 611, HI, "XML parser expands external entities", "Set DtdProcessing.Prohibit and XmlResolver = null."},
    {"NET-LDAP", L_NET, K_SET, ".Filter", 0, F_TAINT, NULL, X_CODE, 90, HI, "LDAP filter built from user input", "Escape LDAP metacharacters."},
    {"NET-HASH", L_NET, K_CALL, "MD5.Create|SHA1.Create|MD5CryptoServiceProvider|SHA1Managed|SHA1CryptoServiceProvider|MD5.HashData|SHA1.HashData", 0, 0, NULL, 0, 328, ME, "Weak hash function", FIX_HASH},
    {"NET-CIPHER", L_NET, K_CALL, "DES.Create|TripleDES.Create|RC2.Create|DESCryptoServiceProvider|TripleDESCryptoServiceProvider|RC2CryptoServiceProvider", 0, 0, NULL, 0, 327, HI, "Weak cipher", "Use AesGcm."},
    {"NET-CIPHER", L_NET, K_LINE, NULL, 0, 0, "CipherMode\\.ECB", 0, 327, HI, "ECB mode leaks plaintext structure", "Use AesGcm."},
    {"NET-RAND", L_NET, K_LINE, NULL, 0, 0, "(?i)" SECRET_WORDS ".*new Random\\(", 0, 338, ME, "Secret generated with a predictable RNG", "Use RandomNumberGenerator."},
    {"NET-TLS", L_NET, K_LINE, NULL, 0, 0, "DangerousAcceptAnyServerCertificateValidator|ServerCertificate(Custom)?ValidationCallback *\\+?= *.*(=> *true|return true)", 0, 295, HI, "TLS certificate check disabled", FIX_TLS},
    {"NET-VALIDATE", L_NET, K_LINE, NULL, 0, 0, "(?i)[\\[<]ValidateInput\\(false\\)|validateRequest *= *\"false\"", 0, 20, ME, "ASP.NET request validation disabled", "Leave validation on."},

    /* ---- Ruby ---- */
    {"RB-SQL", L_RUBY, K_ARG, "*where|*find_by_sql|.execute|*order|.exec_query|.select_all|.exec|*joins|*group|*having|*pluck|.query|*delete_all|*update_all", 0, 0, NULL, X_SQL, 89, CR, "SQL statement built from variables", "Use placeholders: where('name = ?', value)."},
    {"RB-CMD", L_RUBY, K_ARG, "system|exec|spawn|IO.popen|Open3.capture2|Open3.capture3|Open3.capture2e|Open3.popen3|Kernel.system|Kernel.exec|PTY.spawn", 0, 0, NULL, X_CMD, 78, CR, "Shell command built from variables", "Pass program and arguments separately: system('ls', dir)."},
    {"RB-CMD", L_RUBY, K_TICK, NULL, 0, 0, NULL, X_CMD, 78, CR, "Backtick command contains variables", "Use Open3.capture2 with separate arguments."},
    {"RB-EVAL", L_RUBY, K_ARG, "*eval|*instance_eval|*class_eval|*module_eval", 0, F_BARE, NULL, X_CODE, 95, CR, "Dynamic code evaluation", FIX_CODE},
    {"RB-SEND", L_RUBY, K_ARG, "*send|*public_send|*__send__|*constantize|*const_get", 0, F_TAINT, NULL, X_CODE, 470, HI, "User input selects the method or class", "Allow-list the permitted names."},
    {"RB-DESERIALIZE", L_RUBY, K_ARG, "Marshal.load|Marshal.restore|YAML.unsafe_load|Oj.load", 0, F_BARE, NULL, X_OBJ, 502, HI, "Deserialization of untrusted data", FIX_OBJ},
    {"RB-DESERIALIZE", L_RUBY, K_ARG, "YAML.load|Psych.load", 0, F_TAINT, NULL, X_OBJ, 502, HI, "YAML.load() on user input", "Use YAML.safe_load."},
    {"RB-PATH", L_RUBY, K_ARG, "File.open|File.read|File.write|File.delete|IO.read|File.readlines|send_file|FileUtils.rm|FileUtils.rm_rf|Dir.entries|File.new|open", 0, F_TAINT, NULL, X_PATH, 22, HI, "File path comes from user input", FIX_PATH},
    {"RB-XSS", L_RUBY, K_ARG, "raw", 0, F_TAINT, NULL, X_HTML, 79, HI, "User input marked as safe HTML", "Drop raw/html_safe and let Rails escape it."},
    {"RB-XSS", L_RUBY, K_LINE, NULL, 0, 0, "(params|cookies|request)\\b.*\\.html_safe|render +(inline|html): .*params", 0, 79, HI, "User input marked as safe HTML", "Drop html_safe and let Rails escape it."},
    {"RB-SSRF", L_RUBY, K_ARG, "Net.HTTP.get|URI.open|Net.HTTP.get_response|HTTParty.get|HTTParty.post|RestClient.get|Faraday.get|Net.HTTP.start", 0, F_TAINT, NULL, X_URL, 918, HI, "Server request to a user-supplied address", FIX_URL},
    {"RB-REDIRECT", L_RUBY, K_ARG, "redirect_to|redirect", 0, F_TAINT, NULL, X_URL, 601, ME, "Open redirect", FIX_REDIR},
    {"RB-MASS", L_RUBY, K_CALL, ".permit!|permit!", 0, 0, NULL, 0, 915, ME, "Mass assignment of all parameters", "List the permitted attributes."},
    {"RB-HASH", L_RUBY, K_LINE, NULL, 0, 0, "\\bDigest::(MD5|SHA1)\\b|OpenSSL::Digest::(MD5|SHA1)\\b", 0, 328, ME, "Weak hash function", FIX_HASH},
    {"RB-CIPHER", L_RUBY, K_LINE, NULL, 0, 0, "(?i)Cipher(\\.new|::Cipher\\.new)\\(['\"](des|rc4|bf|[a-z0-9-]*ecb)", 0, 327, HI, "Weak cipher or mode", FIX_CIPHER},
    {"RB-TLS", L_RUBY, K_LINE, NULL, 0, 0, "OpenSSL::SSL::VERIFY_NONE|\\bverify: *false|verify_ssl(:| =>| *=) *false", 0, 295, HI, "TLS certificate check disabled", FIX_TLS},
    {"RB-CSRF", L_RUBY, K_LINE, NULL, 0, 0, "skip_before_action +:verify_authenticity_token", 0, 352, ME, "CSRF protection disabled", "Keep it on for browser-facing actions."},
    {"RB-RAND", L_RUBY, K_LINE, NULL, 0, 0, "(?i)" SECRET_WORDS ".*(\\brand\\b|Random\\.(new|rand))", 0, 338, ME, "Secret generated with a predictable RNG", "Use SecureRandom."},

    /* ---- Bash ---- */
    {"SH-EVAL", L_BASH, K_LINE, NULL, 0, 0, "(^|[;&|({]|\\bthen|\\bdo|\\belse)\\s*eval\\s+[^#;]*[$`]", 0, 95, HI, "eval of expanded data", "Call the command directly, using arrays for arguments."},
    {"SH-PIPE", L_BASH, K_LINE, NULL, 0, 0, "\\b(curl|wget)\\b[^;#]*\\|\\s*(sudo\\s+)?(\\S*/)?(ba|z|k|da)?sh\\b", 0, 494, HI, "Downloaded script piped into a shell", "Download, verify a checksum or signature, then run."},
    {"SH-PIPE", L_BASH, K_LINE, NULL, 0, 0, "\\b(bash|sh|source|eval|\\.)\\s+(-c\\s+)?[\"']?(<\\(|\\$\\()\\s*(curl|wget)\\b", 0, 494, HI, "Downloaded script executed directly", "Download, verify a checksum or signature, then run."},
    {"SH-SHC", L_BASH, K_LINE, NULL, 0, 0, "\\b(ba|z|k)?sh\\s+-c\\s+(\"[^\"]*\\$|\\$)", 0, 78, HI, "Variables expanded inside sh -c", "Pass values as arguments: sh -c 'cmd \"$1\"' _ \"$value\"."},
    {"SH-RM", L_BASH, K_LINE, NULL, 0, 0, "\\brm\\s+-[a-zA-Z]*[rR][a-zA-Z]*\\s+(-\\S+\\s+)*(\\$[A-Za-z_0-9{]|\"\\$\\{?[A-Za-z_0-9]+\\}?/)", 0, 73, ME, "Recursive delete of an unchecked variable", "Quote it and use ${VAR:?} so an empty value aborts."},
    {"SH-CMD", L_BASH, K_LINE, NULL, 0, 0, "(^|[;&|({]|\\bthen|\\bdo)\\s*(\"\\$[1-9@]\"|\\$[1-9@*])(\\s|;|$)", 0, 78, ME, "Script argument executed as a command", "Match the argument against a fixed list with case."},
    {"SH-SQL", L_BASH, K_LINE, NULL, 0, 0, "(?i)\\b(mysql|psql|sqlite3)\\b.*\"[^\"]*\\b(select|insert|update|delete)\\b[^\"]*\\$", 0, 89, HI, "SQL statement built from variables", "Use the client's bind variables, e.g. psql -v."},
    {"SH-TLS", L_BASH, K_LINE, NULL, 0, 0, "\\bcurl\\b[^|;]*\\s(-[a-zA-Z]*k[a-zA-Z]*|--insecure)(\\s|$)|\\bwget\\b[^|;]*--no-check-certificate|StrictHostKeyChecking[= ]no|GIT_SSL_NO_VERIFY=(1|true)|sslVerify[= ]false", 0, 295, HI, "Certificate or host key check disabled", FIX_TLS},
    {"SH-CHMOD", L_BASH, K_LINE, NULL, 0, 0, "\\bchmod\\s+(-\\S+\\s+)*(0?777|0?666|a\\+rwx|o\\+w|[ugo]*o[ugo]*\\+[rx]*w)", 0, 732, ME, "World-writable permissions", "Grant only the access that is needed."},
    {"SH-TMP", L_BASH, K_LINE, NULL, 0, 0, "(>|\\btee\\s|\\btouch\\s|-o\\s*|=)\\s*\"?/tmp/[A-Za-z0-9_.-]*(\\$\\$|[A-Za-z0-9_-])*(\\s|\"|;|$)", 0, 377, ME, "Predictable temporary file", "Use mktemp."},
    {"SH-PASSARG", L_BASH, K_LINE, NULL, 0, 0, "\\bmysql(dump)?\\b.*\\s-p[^\\s\"']+|\\bsshpass\\s+-p|\\bcurl\\b.*\\s(-u|--user)\\s+\\S+:\\S+", 0, 214, ME, "Password visible in the process list", "Use a protected config file or standard input."},
    {"SH-HASH", L_BASH, K_LINE, NULL, 0, 0, "\\b(md5sum|sha1sum)\\b|openssl\\s+(dgst\\s+-)?(md5|sha1)\\b", 0, 328, LO, "Weak hash function", "Use sha256sum."},
    {"SH-SUDO", L_BASH, K_LINE, NULL, 0, 0, "NOPASSWD: *ALL", 0, 250, HI, "Unrestricted passwordless sudo", "Limit sudoers to the exact commands needed."},
};
const int NRULES = (int)(sizeof RULES / sizeof *RULES);
