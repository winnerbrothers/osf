import json, sys
sys.path.insert(0, __file__.replace("\\", "/").rsplit("/interop/", 1)[0] + "/python/src")
import osf
f, *a = json.loads(sys.argv[1])
F = {"encrypt": osf.encrypt, "decrypt": osf.decrypt_text, "sign": osf.sign, "verify": osf.verify, "lock": osf.lock_key, "unlock": osf.unlock_key}
print(json.dumps(F[f](*a)))
