"""
DecodeLabs - Project 3: Random Password Generator
----------------------------------------------------
A secure password generator with a simple Tkinter GUI.

Key concepts used (matching the training brief):
- secrets module  -> cryptographically secure randomness (NOT random.choice)
- string module   -> ascii_letters, digits, punctuation character pools
- ''.join(list)   -> efficient O(N) string building instead of += in a loop
- Input validation -> guards against bad/empty length values
- Entropy display -> E = L * log2(R) shown to the user
"""

import string
import secrets
import math
import tkinter as tk
from tkinter import ttk, messagebox


# ---------------------------------------------------------
# PHASE 2: Core password generation logic (backend engine)
# ---------------------------------------------------------
def generate_password(length: int, use_upper=True, use_lower=True,
                       use_digits=True, use_symbols=True,
                       require_each_selected=True) -> str:
    """
    Generate a cryptographically secure random password.

    length: desired password length (int)
    use_upper/use_lower/use_digits/use_symbols: which character pools to include
    require_each_selected: if True, guarantees at least one character
                            from every selected pool is present
    """
    pools = []
    if use_upper:
        pools.append(string.ascii_uppercase)
    if use_lower:
        pools.append(string.ascii_lowercase)
    if use_digits:
        pools.append(string.digits)
    if use_symbols:
        pools.append(string.punctuation)

    if not pools:
        raise ValueError("At least one character set must be selected.")

    # Combine all selected pools into a single character universe
    full_pool = "".join(pools)

    if length < len(pools) and require_each_selected:
        raise ValueError(
            f"Length must be at least {len(pools)} to include one "
            f"character from each selected category."
        )

    # secrets.choice() taps OS-level entropy -> unpredictable, not
    # the deterministic Mersenne Twister used by the `random` module.
    password_chars = [secrets.choice(full_pool) for _ in range(length)]

    if require_each_selected:
        # Guarantee at least one char from each selected pool by
        # overwriting random positions in the already-random list.
        positions = list(range(length))
        secrets.SystemRandom().shuffle(positions)
        for pool, pos in zip(pools, positions):
            password_chars[pos] = secrets.choice(pool)

    # .join() builds the final string in linear time (O(N)),
    # avoiding the O(N^2) cost of repeated string concatenation (+=).
    return "".join(password_chars)


def calculate_entropy(length: int, pool_size: int) -> float:
    """E = L * log2(R) -- bits of entropy."""
    if pool_size <= 0 or length <= 0:
        return 0.0
    return length * math.log2(pool_size)


def strength_label(entropy_bits: float) -> str:
    if entropy_bits < 40:
        return "Weak"
    elif entropy_bits < 60:
        return "Moderate"
    elif entropy_bits < 80:
        return "Strong"
    else:
        return "Very Strong"


# ---------------------------------------------------------
# PHASE 1 + 3: GUI (Input validation + Output / display)
# ---------------------------------------------------------
class PasswordGeneratorApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("DecodeLabs - Secure Password Generator")
        self.geometry("480x440")
        self.resizable(False, False)
        self.configure(bg="#f0f4f0")

        self._build_widgets()

    def _build_widgets(self):
        pad = {"padx": 16, "pady": 6}

        title = tk.Label(
            self, text="🔐 Random Password Generator",
            font=("Segoe UI", 16, "bold"), bg="#f0f4f0", fg="#3c5a3c"
        )
        title.pack(pady=(16, 4))

        subtitle = tk.Label(
            self, text="Project 3 · DecodeLabs Industrial Training Kit",
            font=("Segoe UI", 9), bg="#f0f4f0", fg="#6b8068"
        )
        subtitle.pack(pady=(0, 12))

        # --- Length input ---
        length_frame = tk.Frame(self, bg="#f0f4f0")
        length_frame.pack(**pad)

        tk.Label(length_frame, text="Password Length:", bg="#f0f4f0",
                 font=("Segoe UI", 10)).pack(side="left")

        self.length_var = tk.StringVar(value="16")
        length_entry = tk.Entry(length_frame, textvariable=self.length_var,
                                 width=6, font=("Segoe UI", 10), justify="center")
        length_entry.pack(side="left", padx=8)

        tk.Label(length_frame, text="(NIST 2024 recommends 15+)",
                 bg="#f0f4f0", font=("Segoe UI", 8, "italic"),
                 fg="#888").pack(side="left")

        # --- Character set checkboxes ---
        options_frame = tk.LabelFrame(self, text="Character Sets",
                                       bg="#f0f4f0", font=("Segoe UI", 10, "bold"),
                                       fg="#3c5a3c", padx=10, pady=8)
        options_frame.pack(fill="x", padx=20, pady=8)

        self.upper_var = tk.BooleanVar(value=True)
        self.lower_var = tk.BooleanVar(value=True)
        self.digits_var = tk.BooleanVar(value=True)
        self.symbols_var = tk.BooleanVar(value=True)

        tk.Checkbutton(options_frame, text="Uppercase (A-Z)", variable=self.upper_var,
                        bg="#f0f4f0", font=("Segoe UI", 9)).grid(row=0, column=0, sticky="w", pady=2)
        tk.Checkbutton(options_frame, text="Lowercase (a-z)", variable=self.lower_var,
                        bg="#f0f4f0", font=("Segoe UI", 9)).grid(row=1, column=0, sticky="w", pady=2)
        tk.Checkbutton(options_frame, text="Digits (0-9)", variable=self.digits_var,
                        bg="#f0f4f0", font=("Segoe UI", 9)).grid(row=0, column=1, sticky="w", padx=20, pady=2)
        tk.Checkbutton(options_frame, text="Symbols (!@#$...)", variable=self.symbols_var,
                        bg="#f0f4f0", font=("Segoe UI", 9)).grid(row=1, column=1, sticky="w", padx=20, pady=2)

        self.guarantee_var = tk.BooleanVar(value=True)
        tk.Checkbutton(options_frame, text="Guarantee at least one char from each selected set",
                        variable=self.guarantee_var, bg="#f0f4f0",
                        font=("Segoe UI", 9)).grid(row=2, column=0, columnspan=2, sticky="w", pady=(6, 0))

        # --- Generate button ---
        generate_btn = tk.Button(
            self, text="Generate Password", command=self.on_generate,
            bg="#5a8a5a", fg="white", font=("Segoe UI", 11, "bold"),
            activebackground="#4a7a4a", relief="flat", pady=8, cursor="hand2"
        )
        generate_btn.pack(fill="x", padx=20, pady=(10, 6))

        # --- Result display ---
        result_frame = tk.Frame(self, bg="#f0f4f0")
        result_frame.pack(fill="x", padx=20, pady=6)

        self.result_var = tk.StringVar(value="")
        result_entry = tk.Entry(result_frame, textvariable=self.result_var,
                                 font=("Consolas", 13), justify="center",
                                 state="readonly", readonlybackground="white",
                                 relief="solid", bd=1)
        result_entry.pack(side="left", fill="x", expand=True, ipady=6)

        copy_btn = tk.Button(result_frame, text="Copy", command=self.on_copy,
                              bg="#cfe0cf", relief="flat", padx=10, cursor="hand2")
        copy_btn.pack(side="left", padx=(8, 0))

        # --- Strength / entropy display ---
        self.strength_var = tk.StringVar(value="Entropy: -- bits  |  Strength: --")
        strength_label_widget = tk.Label(
            self, textvariable=self.strength_var, bg="#f0f4f0",
            font=("Segoe UI", 9, "italic"), fg="#555"
        )
        strength_label_widget.pack(pady=(4, 12))

        footer = tk.Label(
            self, text="Powered by Python's secrets module — not random.choice()",
            bg="#f0f4f0", font=("Segoe UI", 8), fg="#999"
        )
        footer.pack(side="bottom", pady=8)

    # -----------------------------------------------------
    # Event handlers
    # -----------------------------------------------------
    def on_generate(self):
        # --- Phase 1: Input validation ---
        raw_length = self.length_var.get().strip()

        if not raw_length.isdigit():
            messagebox.showerror("Invalid Input", "Password length must be a positive whole number.")
            return

        length = int(raw_length)

        if length <= 0:
            messagebox.showerror("Invalid Input", "Password length must be greater than 0.")
            return
        if length > 128:
            messagebox.showerror("Invalid Input", "Please choose a length of 128 or fewer characters.")
            return

        use_upper = self.upper_var.get()
        use_lower = self.lower_var.get()
        use_digits = self.digits_var.get()
        use_symbols = self.symbols_var.get()

        if not any([use_upper, use_lower, use_digits, use_symbols]):
            messagebox.showerror("Invalid Input", "Select at least one character set.")
            return

        try:
            password = generate_password(
                length,
                use_upper=use_upper,
                use_lower=use_lower,
                use_digits=use_digits,
                use_symbols=use_symbols,
                require_each_selected=self.guarantee_var.get(),
            )
        except ValueError as e:
            messagebox.showerror("Generation Error", str(e))
            return

        # --- Phase 3: Output + entropy proof ---
        pool_size = sum([
            len(string.ascii_uppercase) if use_upper else 0,
            len(string.ascii_lowercase) if use_lower else 0,
            len(string.digits) if use_digits else 0,
            len(string.punctuation) if use_symbols else 0,
        ])
        entropy = calculate_entropy(length, pool_size)
        label = strength_label(entropy)

        self.result_var.set(password)
        self.strength_var.set(f"Entropy: {entropy:.1f} bits  |  Strength: {label}")

    def on_copy(self):
        password = self.result_var.get()
        if not password:
            messagebox.showinfo("Nothing to Copy", "Generate a password first.")
            return
        self.clipboard_clear()
        self.clipboard_append(password)
        messagebox.showinfo("Copied", "Password copied to clipboard!")


if __name__ == "__main__":
    app = PasswordGeneratorApp()
    app.mainloop()