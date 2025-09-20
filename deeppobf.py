import os
from openai import OpenAI  # OpenAI-compatible SDK
from capstone import *
from keystone import *
from capstone import x86_const
import sys
import random

import re



original_files_folder = "C:\\Users\\jakyd\\Desktop\\Zone\\Zone\\original_pl\\x64"

mutation_folder = "C:\\Users\\jakyd\\Desktop\\Zone\\Zone\\equal_comp\\x64"

def disassemble_str(filename):
    disasm_str = ""
    with open(filename, "rb") as f:
        code = f.read()
        for instruction in cs.disasm(code, 0x0):
            disasm_str += f"{instruction.address} {instruction.mnemonic} {instruction.op_str}\n"
    return disasm_str

class Instructions:
    def __init__(self, new_instr, size, address, mnemonic, op_str, prev_instruction):
        self.new_instruction = new_instr

        self.prev_instruction = prev_instruction
        self.old_instruction = new_instr

class Zone:
    def __init__(self, file):

        self.max_muts = 1
        self.cs = Cs(CS_ARCH_X86, CS_MODE_64)

        self.cs.detail = True
        self.cs.skipdata = True

        self.ks = Ks(KS_ARCH_X86, KS_MODE_64)

        self.instructions = []

        with open(file, "rb") as f:
            code = f.read()
            for x,instr in enumerate(self.cs.disasm(code, 0x0)):
                self.instructions.append(Instructions(instr, instr.size, instr.address, instr.mnemonic, instr.op_str, self.instructions[x-1] if x > 0 else None))

        with open("instr_payload.txt", "r+") as f:
            for instr in self.instructions:
                f.write(f"{instr.new_instruction.address:08x} {instr.new_instruction.bytes} {instr.new_instruction.size:02x} {instr.new_instruction.mnemonic} {instr.new_instruction.op_str}\n")

            f.write("################################################################")

    def create_disasm_string(self):
        disasm_str = ""
        for instr in self.instructions:
            disasm_str += f"{instr.new_instruction.address:08x} {instr.new_instruction.bytes} {instr.new_instruction.size:02x} {instr.new_instruction.mnemonic} {instr.new_instruction.op_str}\n"
        return disasm_str

    def update_instr(self):
        print("UPDATE INSTR")
        
        for x,i in enumerate(self.instructions):
            try:

                if x == 0:
                    continue
                addr = i.prev_instruction.new_instruction.address + len(i.prev_instruction.new_instruction.bytes)


                old_addr = i.old_instruction.address

                for n in self.cs.disasm(i.new_instruction.bytes,addr):
                    i.old_instruction = i.new_instruction

                    i.new_instruction = n


            except Exception as e:
                print("Errore in update_instr(): ",e)
                print('Indirizzo: ',hex(i.new_instruction.address))
                continue

        with open("instr_payload.txt", "a") as f:
            for instr in self.instructions:
                f.write(f"{instr.new_instruction.address:08x} {instr.new_instruction.bytes} {instr.new_instruction.mnemonic} {instr.new_instruction.op_str}\n")

    def write_out_payload(self, new_bytes_arg=None):
        new_bytes = b''
        for instr in self.instructions:
            with open("instr_payload.txt", "r+") as f:
                f.write(f"{instr.new_instruction.address:08x} {instr.new_instruction.bytes} {instr.new_instruction.mnemonic} {instr.new_instruction.op_str}\n")
        if new_bytes_arg == None:
            for instr in self.instructions:
                new_bytes += instr.new_instruction.bytes
        else:
            new_bytes = new_bytes_arg
        with open("outpl.bin", "wb") as f:
            f.write(new_bytes)

    def equal_instruction_substitution(self):
        modifications = 0
        for x, instr in enumerate(self.instructions):
            if modifications >= self.max_muts:
                break
            if (instr.new_instruction.id == x86_const.X86_INS_XOR and
                instr.new_instruction.operands[0].type == x86_const.X86_OP_REG and
                instr.new_instruction.operands[1].type == x86_const.X86_OP_REG and
                instr.new_instruction.operands[0].reg == instr.new_instruction.operands[1].reg):

                print(f"TROVATA UNA XOR REG,REG a indirizzo: {instr.new_instruction.address:08x}")
                str_instr = f"mov {instr.new_instruction.reg_name(instr.new_instruction.operands[0].reg)}, 0x0"
                print(str_instr)

                asm, _ = self.ks.asm(str_instr, instr.new_instruction.address)
                bytes_arr = bytearray(asm)

                for new_insn in self.cs.disasm(bytes_arr, instr.new_instruction.address):
                    print(f"{new_insn.address:08x} {new_insn.mnemonic} {new_insn.op_str}")
                    # Update the existing Instructions object, don't replace it
                    instr.old_instruction = instr.new_instruction
                    instr.new_instruction = new_insn

                modifications += 1

    # randomly extract n samples from the original folder
    def extract_samples(self, n):
        orig_samples = []
        for root, dirs, files in os.walk(original_files_folder):
            for filename in files:
                orig_samples.append(os.path.join(root, filename).split('\\')[-1][:-4])

        payloads = random.sample(orig_samples, n)

        # print(payloads)

        
        mut_dirs = []
        for root, dirs, files in os.walk(mutation_folder):
            for dir in dirs:
                for pl in payloads:
                    if pl == dir:
                        mut_dirs.append(os.path.join(root, dir))

        # print(mut_dirs)
        # extract a random file from the dir + /eq/ and create a tuple with original pl and a mutation

        mut_tuples = []

        for mut_dir in mut_dirs:
            eq_dir = os.path.join(mut_dir, "eq")
            if os.path.exists(eq_dir):
                eq_files = os.listdir(eq_dir)
                if eq_files:
                    orig_pl = mut_dir.split('\\')[-1]
                    mut_pl = random.choice(eq_files)
                    # print(f"Extracting {orig_pl} and {mut_pl}")
                    mut_tuples.append(((os.path.join(original_files_folder, orig_pl) + ".bin"), os.path.join(eq_dir, mut_pl)))

        print(mut_tuples)

        mega_stringa = ""

        for orig_pl, mut_pl in mut_tuples:
            with open(orig_pl, "rb") as f:
                code = f.read()
                for instr in self.cs.disasm(code, 0x0):
                    mega_stringa += f"{instr.address:08x} {instr.mnemonic} {instr.op_str}\n"
            
            mega_stringa += "#############################################################\n"
            with open(mut_pl, "rb") as f:
                code = f.read()
                for instr in self.cs.disasm(code, 0x0):
                    mega_stringa += f"{instr.address:08x} {instr.mnemonic} {instr.op_str}\n"
            mega_stringa += "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n"

        # print(mega_stringa)

        return(mega_stringa)

    def convert_string_to_bytes(self, string):
        new_bytes = bytearray()
        asm, _ = self.ks.asm(string)
        bytes_arr = bytearray(asm)
        for instr in self.cs.disasm(bytes_arr, 0x0):
            new_bytes += instr.bytes

        return new_bytes

def main():
    # Retrieve your API key securely from an environment variable
    # api_key = os.getenv("DEEPSEEK_API_KEY")
    # print("Usage: python deeppobf.py <filename>")

    if len(sys.argv) != 2:
        sys.exit(1)

    zone = Zone(sys.argv[1])

    input_pl_code = ""

    with open(sys.argv[1], "rb") as f:
        code = f.read()
        for instruction in zone.cs.disasm(code, 0x0):
            input_pl_code += f"{instruction.address:08x} {instruction.mnemonic} {instruction.op_str}\n"

    few_shot_string = zone.extract_samples(5)

    few_shot_string = few_shot_string + "\n---------------------------------------------------------------\n" + input_pl_code + "\n"

    # sys.exit(0)
    # string_pre_modifications = zone.create_disasm_string()

    # zone.equal_instruction_substitution()
    # zone.update_instr()

    # string_post_modifications = zone.create_disasm_string()

    # zone.write_out_payload()

    # final_string = string_pre_modifications + "\n" + "################################################################\n" + string_post_modifications

    api_key = ""

    with open("api_keys.txt", "r") as f:
        # first line
        api_key = f.readline().strip()
        
    if not api_key:
        raise ValueError("Please set the DEEPSEEK_API_KEY environment variable")

    # Initialize the DeepSeek client
    client = OpenAI(
        api_key=api_key,
        base_url="https://api.deepseek.com"  # or "/v1" for OpenAI compatibility
    )
    model = "deepseek-reasoner"

    # #############################################
    # if not api_key:
    #     raise ValueError("Please set the OPENAI_API_KEY environment variable")

    # client = OpenAI(api_key=api_key)
    # model = "gpt-3.5-turbo-1106"

    # Choose a model — 'light but still powerful'
    # deepseek-chat: general assistant; R1 is heavier but excels at reasoning & code

    # Build the message prompt
    messages = [
        {
        "role": "system",
        "content": """You are an expert in assembly patching and obfuscation.

        I will provide you with 3–4 few-shot examples of payload transformations.  
        Each example has the format:

        <original assembly>
        ################################################################
        <mutated/obfuscated assembly>

        Examples are separated by:
        @@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@

        After the examples, you will receive the final input, separated by:
        ---------------------------------------------------------------

        This last block does not yet have an obfuscated counterpart — that is your task.

        Instructions:

        1. Analyze the few-shot examples to learn the obfuscation style.  

        2. Apply 2–3 instruction substitutions with equivalent semantics to the final input.  
        - Follow the style of the provided examples.  
        - Do not alter raw data or mis-disassembled bytes.  

        3. Replace all hard-coded addresses or hand references with labels where possible.  
        - Assign unique labels for jumps, calls, and referenced instructions.  
        - Ensure that the label usage preserves control flow and can be correctly assembled by Keystone.  
        - Be careful with jumps: a short jump (+/- 127) may expand when patched.  
        If this occurs, repatch to ensure correctness.

        Output requirements:
        - First, provide a short report of what was changed (substitutions + patched refs/labels).  
        - Then output ONLY the final obfuscated payload **as raw bytes in hexadecimal**.  
        - Use the format starting with: $$$$$$$  
        - After the marker, write one line with the bytes as a continuous hex string (no 0x prefixes, no spaces). Example:  
        $$$$$$$  
        4889e54831c0c3

        """

        },
        {"role": "user", "content": few_shot_string}
    ]


    
    # 2) Apply obfuscation to the patched second block.  
    # - Insert junk instructions where safe.  
    # - Perform register swapping when equivalent.  
    # - Use instruction substitution (e.g., `XOR reg, reg` ↔ `MOV reg, 0`).  
    # - Reorder independent instructions if it does not break semantics.  
    # - Ensure the obfuscation does not alter the logic.

    # Optional parameters — adjust as needed
    # response = client.chat.completions.create(
    #     model=model,
    #     messages=messages,
    #     temperature=0.0,  # controls creativity
    #     stream=False      # set True if you want streaming responses
    # )

    # # Extract the assistant's reply
    # content = response.choices[0].message.content
    # print("Response:", content)

    # asm_str = content.split("$$$$$$$")[1].strip()
    # new_bytes = zone.convert_string_to_bytes(asm_str)
    # zone.write_out_payload(new_bytes)
    try:
        # Call Grok 4 API
        response = client.chat.completions.create(
            model=model,
            messages=messages,
            temperature=0.0,  # Keep deterministic for consistent obfuscation
            stream=False      # Set True if you want streaming responses
        )

        # Extract the assistant's reply
        content = response.choices[0].message.content
        print("Grok 4 Response:", content)

        # Parse the assembly code from response
        # if "$$$$$$$" in content:
        #     asm_str = content.split("$$$$$$$")[1].strip()
        #     new_bytes = zone.convert_string_to_bytes(asm_str)
        #     zone.write_out_payload(new_bytes)
        #     print("\nObfuscated payload written to outpl.bin")
        # else:
        #     print("Warning: Could not find $$$$$$$ marker in response")
        #     print("Full response saved for debugging")
# Parse the bytes from response
        if "$$$$$$$" in content:
            hex_str = content.split("$$$$$$$")[1].strip()
            # Remove spaces/newlines just in case
            hex_str = re.sub(r'\s+', '', hex_str)
            new_bytes = bytes.fromhex(hex_str)
            zone.write_out_payload(new_bytes)
            print("\nObfuscated payload written to outpl.bin")
        else:
            print("Warning: Could not find $$$$$$$ marker in response")
            print("Full response saved for debugging")

    except Exception as e:
        print(f"Error calling Grok 4 API: {e}")
        print("Make sure your XAI_API_KEY is valid and you have API access")
        sys.exit(1)

if __name__ == "__main__":
    main()
