# exe_entry.py
# Entry point used by PyInstaller to build the Windows executable.

import multiprocessing
import sys
from codesentry.cli_main import main

if __name__ == "__main__":
    multiprocessing.freeze_support()    # the other processes of a big scan run this file too
    sys.exit(main())
