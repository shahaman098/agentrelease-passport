"""Which imported packages the gate can clear without reading them."""

# Written out so the verdict is the same on every Python version.
STANDARD_LIBRARY = frozenset("""
__future__ abc aifc annotationlib antigravity argparse array ast asynchat asyncio asyncore atexit audioop base64
bdb binascii binhex bisect builtins bz2 cProfile calendar cgi cgitb chunk cmath cmd code codecs codeop
collections colorsys compileall compression concurrent configparser contextlib contextvars copy copyreg crypt
csv ctypes curses dataclasses datetime dbm decimal difflib dis distutils doctest email encodings ensurepip enum
errno faulthandler fcntl filecmp fileinput fnmatch formatter fractions ftplib functools gc genericpath getopt
getpass gettext glob graphlib grp gzip hashlib heapq hmac html http idlelib imaplib imghdr imp importlib inspect
io ipaddress itertools json keyword lib2to3 linecache locale logging lzma mailbox mailcap marshal math mimetypes
mmap modulefinder msilib msvcrt multiprocessing netrc nis nntplib nt ntpath nturl2path numbers opcode operator
optparse os ossaudiodev parser pathlib pdb pickle pickletools pipes pkgutil platform plistlib poplib posix
posixpath pprint profile pstats pty pwd py_compile pyclbr pydoc pydoc_data pyexpat queue quopri random re
readline reprlib resource rlcompleter runpy sched secrets select selectors shelve shlex shutil signal site smtpd
smtplib sndhdr socket socketserver spwd sqlite3 sre_compile sre_constants sre_parse ssl stat statistics string
stringprep struct subprocess sunau symbol symtable sys sysconfig syslog tabnanny tarfile telnetlib tempfile
termios textwrap this threading time timeit tkinter token tokenize tomllib trace traceback tracemalloc tty
turtle turtledemo types typing unicodedata unittest urllib uu uuid venv warnings wave weakref webbrowser winreg
winsound wsgiref xdrlib xml xmlrpc zipapp zipfile zipimport zlib zoneinfo
""".split())

# Common packages that work on this machine only.
LOCAL_WORK = frozenset("""
PIL attr attrs bs4 click colorama cv2 dateutil dotenv fastapi flask jinja2 jsonschema lxml markdown markupsafe
matplotlib networkx nltk numpy orjson pydantic pydantic_settings pypdf pytest pytz regex rich scipy seaborn
sklearn starlette sympy tabulate toml tomli tqdm typer typing_extensions tzdata ujson uvicorn werkzeug yaml
""".split())

# HTTP libraries the gate follows call by call.
FOLLOWED = frozenset({"aiohttp", "httpx", "requests", "urllib3"})

KNOWN = STANDARD_LIBRARY | LOCAL_WORK | FOLLOWED
