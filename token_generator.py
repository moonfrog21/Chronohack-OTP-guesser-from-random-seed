import random
import time
from pwn import *

# --- Configuration ---
HOST = "verbal-sleep.picoctf.net"
PORT = 59523  
CONTEXT_WINDOW_MS = 2500  # Total time window to check
GUESSES_PER_CONNECTION = 50 
BLOCK_SIZE_MS = GUESSES_PER_CONNECTION


TOTAL_CONNECTION_ATTEMPTS = CONTEXT_WINDOW_MS // BLOCK_SIZE_MS 


def get_token(input_seed):
    """Generates a 20-character token based on a given seed."""
    length = 20
    alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    random.seed(input_seed)  
    s = ""
    for _ in range(length):
        s += random.choice(alphabet)
    return s

def main():
    context.log_level = 'info' 
    start_time_sec = int(time.time()) 

    initial_seed_ms = start_time_sec * 1000 - (CONTEXT_WINDOW_MS // 2)
    
    log.info(f"Starting brute-force. Checking a {CONTEXT_WINDOW_MS}ms window.")
    log.info(f"Requires {TOTAL_CONNECTION_ATTEMPTS} connection attempts (blocks of {BLOCK_SIZE_MS}ms).")

    for j in range(TOTAL_CONNECTION_ATTEMPTS):
        
        # Calculate the starting millisecond value for this block
        start_seed_for_block = initial_seed_ms + (j * BLOCK_SIZE_MS)
        
        log.info(f"--- Attempt {j + 1}/{TOTAL_CONNECTION_ATTEMPTS} ---")
        log.info(f"Checking seed block starting at: {start_seed_for_block}")
        
        try:
            io = remote(HOST, PORT)
            
            io.recvuntil(b'token (or exit):') 
            
            for i in range(GUESSES_PER_CONNECTION):
                
                guess_seed = start_seed_for_block + i
                token_guess = get_token(guess_seed)
                token_bytes = token_guess.encode('ascii')
                
                # Send the guess
                io.sendline(token_bytes)
                
                try:
                    response = io.recvline(timeout=0.5).strip()
                except EOFError:
                    # Connection closed by server, likely due to guess exhaustion
                    response = b''
                

                if b'Sorry' not in response and response != b'':
                    log.success(f"Found token! Seed: {guess_seed}, Token: {token_guess}")
                    print(response.decode())
                    io.interactive() # Drop to an interactive shell to capture the flag
                    return
                
                try:
                    io.recvuntil(b'token (or exit):', timeout=0.1)
                except:

                     pass 
                
            log.info(f"Block {j + 1} failed (50 guesses sent). Closing connection.")
            io.close()

        except PwnlibException as e:
            # Catches connection errors (socket closed, timeout, etc.)
            log.warning(f"Connection error or closed socket for block {j + 1}: {e}. Trying next block.")
            continue

    log.failure("Brute-force window finished, token not found within the 10-second range.")

if __name__ == "__main__":
    main()
