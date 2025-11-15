#!/usr/bin/env python3
import subprocess
import statistics
from pwn import *
import string
import sys
import time

# ---------------------------
# CONFIGURATION (you fill in)
# ---------------------------
initial = "wY*X5Bb"
count_test = [1858, 1762, 1778, 1779,1810]
remote_conn = 'challs2.crate.nu'    # <-- CHANGE THIS
remote_port = 47193
CHARSET= "ABCDEFGHIJKLMNOPQRSTUVWXYZÆØÅabcdefghijklmnopqrstuvwxyzæøå0123456789{}[]()<>!@#$%^&*()-_=+;:\'\",.?/|_\\"

ATTEMPTS_PER_CHAR = 15               # helps average noise
KEY_LENGTH = 16                    # <-- adjust or auto-detect
PROMPT = "Lösenord:"                  # <-- whatever the binary prints
COUNT_MARKER = "instruktioner"        # word appearing in the output line
DELAY = 0.01                          # optional small delay
flagformat = "cratectf"
FAILSTR = "Fel lösenord"
p = remote(remote_conn, remote_port)



# --------------------------------
# function to query your program
# --------------------------------

def measure(guess: str) -> int:
    """Send a password guess to the CTF binary and extract instruction count."""
    p.send((guess + "\n").encode())
    output = p.recvline()
    output = p.recvline()
    output = str(output)
    if COUNT_MARKER in output:
        numlist = output.split()
        count = int(numlist[5])
        
        if count in count_test:
            count = 205
        if count > 1500:
            print(count)
        return count
    if flagformat in output:
        print("Flag found: " + output)
        return 0
    return 0
    




# -----------------------------
# main reconstruction loop
# -----------------------------

def recover_key():
    discovered = ""
    means_letter = []
    means_position = []

    for position in range(KEY_LENGTH):
        best_char = None
        best_mean = -1
        print(position)

        print(f"[+] Recovering position {position}")
        means_letter = []
        for c in CHARSET:
            guess = initial + discovered + c + "A" * (KEY_LENGTH - len(discovered) - 1)
            print(guess)

            counts = []
            for _ in range(ATTEMPTS_PER_CHAR):
                cnt = measure(guess)
                counts.append(cnt)
                time.sleep(DELAY)

            mean = statistics.mean(counts)

            means_letter.append(mean)
            print(f"  Trying {repr(c)} -> mean={mean}")

            if mean > best_mean:
                best_mean = mean
                best_char = c
        mean_l = statistics.mean(means_letter)        
        print(f"The average mean for all attempts was {mean_l}")
        discovered += best_char
        print(f"[+] So far: {discovered!r}\n")
        
        
    print("[+] Final discovered key:", discovered)


if __name__ == "__main__":
    recover_key()


