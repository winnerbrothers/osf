"""after.py FILE COMMAND...: run COMMAND once FILE holds a complete packed planet of 2,500,000 bytes."""
import os
import sys
import time
path, cmd = sys.argv[1], sys.argv[2:]
end = time.time() + 30
while time.time() < end and not (os.path.exists(path) and os.path.getsize(path) == 24 + 2_500_000 + 3 * 16):
    time.sleep(0.02)
os.execvp(cmd[0], cmd)
