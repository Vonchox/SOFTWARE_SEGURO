"""Señales añadidas al ampliar el corpus a más lenguajes y formatos.

Igual que las de ``features.py``, solo localizan construcciones y controles: la
decisión y la categoría las produce el modelo entrenado. Cada riesgo tiene, si
existe, su control (``CONTROLS``) para que el modelo aprenda también qué es
código seguro. Los controles no abren por sí solos una ventana de análisis.
"""

_SECRET = r"(?:password|passwd|pwd|secret|api_?key|access_?key|(?:api|auth|access)_?token|clave_?secreta)"
_DB = r"(?:select|update|insert|delete)\s[^\n]{3,220}"

RISKS = {
    "sql_concat": (_DB + r"(?:[\"']\s*\.\s*\$|#\{|'?%s'?[^\n]{0,40}Sprintf|\$\{)|Sprintf\([\"'`]" + _DB + r"%[sv]", "Texto SQL unido a una variable"),
    "file_access": (r"\b(?:readFile|readFileSync|createReadStream|sendFile|send_file|file_get_contents|readfile|fopen|[io]?fstream|File\.(?:read|open|ReadAllText|ReadAllBytes|OpenRead)|Files\.(?:readString|readAllBytes|newInputStream|lines)|FileInputStream|FileReader|os\.(?:ReadFile|Open)|ioutil\.ReadFile)\b|(?<![\w.])open\s*\(", "Lectura de un archivo"),
    "path_dynamic": (r"(?:\b(?:path\.join|path\.resolve|os\.path\.join|Path\.Combine|filepath\.Join)|(?<![\w.\"'`)])(?:join|resolve))\s*\((?:[^()\n]|\(\))*\b(?!utf8)[A-Za-z_]\w*(?:\.\w+)*\s*\)|\.resolve\(\s*[A-Za-z_]\w*\s*\)|[\"'][\w./-]*/[\"']\s*[+.]\s*\$?\w|\b(?:read|open)\s*\(\s*[\"'][\w./-]*/#\{", "Ruta construida con una variable"),
    "html_sink": (r"\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|dangerouslySetInnerHTML)\b|<\?=|\becho\s+[\"']<|\bFprintf\s*\(\s*w\b|text/html|return\s+f?[\"']<\w+", "Salida hacia HTML"),
    "html_dynamic": (r"<(?:h[1-6]|p|div|span|li|b|i|a|td|tr|section|title|script|strong|em|ul|body|html|img|option|label|button)\b[^<>\n]*>[^\n]*?(?:\$\{|#\{|[\"']\s*\+\s*\w|[\"']\s*\.\s*\$|%[sv]|\{\w+(?:\.\w+)*[^}\n]*\})|<\?=\s*\$", "Marcado HTML unido a una variable"),
    "raw_echo": (r"<\?=\s*\$\w+(?:\[[^\]]*\])?\s*;?\s*\?>|\becho\s+\$_(?:GET|POST|REQUEST|COOKIE)\b", "Variable impresa en HTML sin codificar"),
    "weak_hash": (r"\b(?:md5|sha1|md4)\s*(?:\(|\.(?:Create|Sum|new|hexdigest))|Digest::(?:MD5|SHA1)|getInstance\(\s*\"(?:MD5|SHA-?1)\"|createHash\(\s*[\"'](?:md5|sha1)", "Algoritmo de resumen débil"),
    "weak_random": (r"\bMath\.random\b|\brandom\.(?:choices?|randint|random|randrange|sample)\b|\b(?:mt_rand|s?rand)\s*\(|\bnew\s+Random\s*\(|\brand\.(?:Intn?|Int63|Read)\b|\$\{?RANDOM\b|\(\(\s*RANDOM\b", "Generador aleatorio no criptográfico"),
    "secret_literal": (_SECRET + r"\w*[\"']?\s*(?::\s*\w+\s*)?(?:=>|[:=])\s*(?:[\"'](?![\"'$<{%]|\s)[^\"'\n$]{4,}[\"']|(?![\"'$<{%/])(?=[^\s;,()\[\]]*\d)[^\s;,()\[\]\"'$/.]{6,}(?=[\s;\"',]|$))", "Credencial escrita como valor literal"),
    "sql_plain_password": (r"\binsert\s+into\s+[^;]*\b(?:password|passwd|clave|contrasena)\b\s*[,)][^;]*\bvalues\s*\([^;]*'(?!\$)[^']{4,}'", "Contraseña insertada como texto"),
    "password_column": (r"\b(?:password|passwd|clave)\s+(?:varchar|text|char)\b", "Columna de contraseña sin resumen"),
    "certificate_bypass": (r"InsecureSkipVerify\s*:\s*true|Certificate\w*ValidationCallback\s*\+?=[^;\n]*=>\s*true|VERIFY_NONE|VERIFYPEER\s*,\s*(?:false|0)|\bcurl\b[^\n]*\s(?:--insecure|-k)\b", "Validación de certificado omitida"),
    "cleartext_database": (r"\b(?:sslmode\s*=\s*disabled?|useSSL\s*=\s*false)\b", "Conexión a base de datos sin cifrado"),
    "plain_listener": (r"\blisten\s+(?:[\w.:\[\]]+:)?\d+\s*;", "Servidor web sin TLS"),
    "proxy": (r"\bproxy_pass\s+http:", "Reenvío de peticiones por HTTP"),
    "weak_protocol": (r"\bssl_protocols\b[^;\n]*\b(?:SSLv[23]|TLSv1(?:\.1)?(?![.\d]))|getInstance\(\s*\"(?:SSL(?:v3)?|TLSv1(?:\.1)?|DES[^\"]*|RC4)\"|VersionTLS1[01]\b|VersionSSL30", "Protocolo o cifrado obsoleto"),
    "encryption_disabled": (r"\b(?:\w*sse_enabled|\w*encrypted|encryption_enabled|enable_encryption)\s*[:=]\s*false\b", "Cifrado en reposo desactivado"),
    "unsafe_deserialize": (r"\bpickle\.loads?\b|\bunsafe_load\b|yaml\.(?:Unsafe|Full)?Loader\b|\bunserialize\s*\(|\bObjectInputStream\b|\breadObject\s*\(|\bMarshal\.load\b|\bBinaryFormatter\b", "Deserialización capaz de construir objetos"),
    "wide_mode": (r"\bchmod\b[^\n]*(?:\b0?o?(?:777|666)\b|a\+rwx)|\bWriteFile\s*\([^\n]*,\s*0o?(?:777|666)\s*\)|\bchmod\s*\([^\n]*0o?(?:777|666)", "Permisos de escritura para cualquier usuario"),
    "wide_grant": (r"\bgrant\s+all\b|\bverbs\s*:\s*\[\s*[\"']\*|permissions\s*:\s*write-all|\"Action\"\s*:\s*\"\*\"", "Concesión de todos los permisos"),
    "public_storage": (r"\b(?:block_public_\w+|ignore_public_acls|restrict_public_buckets)\s*=\s*false|\bacl\s*=\s*\"public-read", "Almacenamiento expuesto al público"),
    "open_network": (r"\b(?:ingress\b[^}]*|source_ranges\s*=\s*\[\s*)\"(?:0\.0\.0\.0/0|::/0)\"", "Entrada de red abierta a cualquier origen"),
    "directory_listing": (r"\bautoindex\s+on\b|\bserveIndex\s*\(|Options\s+\+?Indexes", "Listado de directorio activo"),
    "insecure_cookie": (r"\bcookie[_.]secure\s*=\s*(?:0|off|false)\b|\bcookie\s*\([^\n]*secure\s*:\s*false|\.setSecure\s*\(\s*false|set_cookie\([^\n]*secure\s*=\s*False", "Cookie sin atributo Secure"),
    "privileged": (r"\bprivileged\s*:\s*true|--privileged\b|docker\.sock|allowPrivilegeEscalation\s*:\s*true|host(?:PID|Network)\s*:\s*true", "Contenedor con privilegios del anfitrión"),
    "root_user": (r"^\s*USER\s+(?:root|0)\b|\buser\s*:\s*[\"']?(?:root|0)\b|\brunAsUser\s*:\s*0\b|\brunAsNonRoot\s*:\s*false", "Ejecución como root"),
    "shell_command": (r"\bos\.system\s*\(|\bshell\s*=\s*True|\bchild_process\b|\bshell_exec\s*\(|\bgetRuntime\(\)\.exec|\bexec\.Command\s*\(|(?<![\w.])system\s*\(", "Ejecución de un comando del sistema"),
    "untrusted_expression": (r"^(?!\s*-?\s*[\w-]+\s*:\s*\$\{\{)[^\n]*\$\{\{\s*github\.(?:head_ref|event\.(?:issue|pull_request|comment|review|discussion)\.(?:title|body|head\.ref))\s*\}\}", "Dato externo dentro de un comando de CI"),
    "mutable_action": (r"\buses\s*:\s*[\w./-]+@(?:v?\d+(?:\.\d+)?|main|master|latest)\s*$", "Acción de CI con una referencia que puede cambiar"),
    "pipe_to_shell": (r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh\b", "Script remoto ejecutado sin verificar"),
    "unbounded_copy": (r"\b(?:strcpy|strcat|sprintf|gets)\s*\(", "Copia en memoria sin límite"),
    "format_variable": (r"(?<!\w)printf\s*\(\s*[a-z_]\w*\s*\)|\bfprintf\s*\(\s*\w+\s*,\s*[a-z_]\w*\s*\)|\bsyslog\s*\(\s*\w+\s*,\s*[a-z_]\w*\s*\)", "Variable usada como cadena de formato"),
    "use_after_free": (r"\b(?:delete\s+|free\s*\(\s*)(\w+)\s*\)?\s*;(?:(?!\b\1\s*=[^=])[\s\S]){0,160}?(?:\*\s*\1\b|\b\1\s*->|\(\s*\1\s*\))", "Uso de memoria ya liberada"),
    "indexed_return": (r"\breturn\s+\w+\[\s*[a-z_]\w*\s*\]\s*;", "Acceso por índice variable"),
}

CONTROLS = {
    "path_guard": (r"\b(?:realpath|startsWith|StartsWith|HasPrefix|basename|normalize|is_relative_to|secure_filename|getCanonicalPath|weakly_canonical|canonical|GetFullPath|relative)\b", "Comprobación de la ruta"),
    "html_escape": (r"\b(?:htmlspecialchars|htmlentities|escapeHTML|escapeHtml|escape_html|EscapeString|html\.escape|DOMPurify|sanitize|forHtml|HtmlEncoder|textContent|safe_text)\b", "Codificación de la salida HTML"),
    "strong_hash": (r"\b(?:bcrypt|BCrypt\w*|argon2\w*|scrypt|pbkdf2\w*|password_hash\s*\(|PASSWORD_ARGON2ID|gen_salt|usedforsecurity\s*=\s*False)\b", "Resumen adecuado o ajeno a contraseñas"),
    "strong_random": (r"\b(?:secrets\.\w+|SecureRandom|randomBytes|random_bytes|RandomNumberGenerator|getrandom|openssl\s+rand)\b", "Generador criptográfico"),
    "security_value": (r"(?:token|sesion|session|password|passwd|clave|secret|codigo|\bcode\b|_code|_pin|\botp\b)", "Nombre asociado a una credencial o código"),
    "secret_reference": (r"\b(?:environ|getenv|process\.env|GetEnvironmentVariable|ENV\.fetch|secretKeyRef|_FILE|/run/secrets)\b|(?-i:\$\{[A-Z][A-Z0-9_]+[}:])", "Secreto leído desde el entorno"),
    "safe_loader": (r"\b(?:safe_load|SafeLoader|json\.loads|JSON\.parse|json_decode)\b", "Lectura limitada a datos simples"),
    "tls_listener": (r"\blisten\s+[^;\n]*\bssl\b|\breturn\s+30[18]\s+https", "Servidor web con TLS o redirección"),
    "bounded_copy": (r"\b(?:snprintf|strncpy|strlcpy|fgets|sizeof)\b", "Copia en memoria con límite"),
    "bounds_check": (r"\.at\s*\(|(?:>=|<)\s*(?:\w+\.size\(\)|\w+\.length|\d+)", "Comprobación del índice"),
    "native_memory": (r"\b(?:std::|size_t|unsigned|char\s*\*|int\s+\w+\[)", "Código con memoria gestionada a mano"),
    "argument_escape": (r"\bescapeshellarg\b", "Argumento de comando protegido"),
}
