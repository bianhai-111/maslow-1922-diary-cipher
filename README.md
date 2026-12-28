# Abraham Maslow's 1922 Encrypted Diary — Solution & Verification

**Archival Source:** *Abraham Maslow papers, box M4486, folder 2*, Cummings Center for the History of Psychology, University of Akron (five handwritten pages originally shared publicly in 2020 by Dr. Scott Barry Kaufman, A.J. Jacobs, and Klaus Schmeh on *Cipherbrain* and Reddit `r/codes`).

*(Note: The original archival scan images are not redistributed in this repository out of respect for archival rights; they can be viewed on Klaus Schmeh's [March 6, 2020](https://scienceblogs.de/klausis-krypto-kolumne/2020/03/06/can-you-decipher-abraham-maslows-encrypted-journal/) and [May 22, 2020](https://scienceblogs.de/klausis-krypto-kolumne/2020/05/22/revisited-abraham-maslows-encrypted-journal/) Cipherbrain posts.)*

---

## 1. The 4-Layer Cipher System (Invented by 14-Year-Old Maslow)

After two short warmup entries on August 2–3, 1922 (`"I HAVE NOTHING TO WRITE"` and `"THIS IS MY NEW CODE"`), 14-year-old Abraham Maslow engineered a surprisingly clever four-layer cipher for Pages 3, 4, and 5:

1. **Consonants shift `-1` in the 26-letter English alphabet**  
   `B→a, C→b, D→c, F→e, G→f, H→g, J→i, K→j, L→k, M→l, N→m, P→o, Q→p, R→q, S→r, T→s, V→u, W→v, X→w, Y→x, Z→y`  
   *(Quirk: on Page 4, Maslow occasionally shifts capital pronoun `I` in the 26-letter alphabet `I→h`, producing `lmhqa`, `qxhpr`, and `hohjl`, alongside vowel-shift `I→e` in `rpeom`, `oreph`, and `cdefg`.)*
2. **Vowels shift `-1` inside the 5-vowel cycle `A-E-I-O-U`**  
   `A→u, E→a, I→e, O→i, U→o`  
   *(Quirk: on Page 3, Maslow twice writes an unshifted macron `o=` for the letter `O`—in `DON'T` on Line 11 and six lines below in the `ON` of `"hard on"`.)*
3. **1-Bit Circle `◯` Collision Disambiguator (Hidden Among Decoy Marks)**  
   Because five consonants (`B, F, J, P, V`) shift onto the five vowels (`a, e, i, o, u`), Maslow draws a small circle around consonant-mode vowels (or occasionally underlines them on Page 5):
   - `(a)` = **B** (`BERTHA`, `BUT`, `BE`, `BEFORE`)
   - `(e)` / `e_` = **F** (`BEFORE`, `FALL`, `FOR`, `OFF`)
   - `(i)` / `i_` = **J** (`JERKING`)
   - `(o)` = **P** (`PUPPY`, `PRETTY`)
   - `(u)` / `u_` = **V** (`LOVE`, `LOVED`, `EVERY`, `HAVE`, `HAVEN'T`, `VERY`)  
   All extra carets (`^`), macrons (`=`), underlines (`_`), and circles on padding letters are pure visual decoys.
4. **2-Left / 2-Right Null Padding + Dummy Words (`len ≤ 4`)**  
   - Every real word has **2 random null letters prepended and 2 random null letters appended** (`decode = word[2:-2]`).
   - Any short word of length `≤ 4` (`ap`, `k`, `goa`, `in`, `y`, `oj`, `pro`, `rabt`, `uv`, `bu`, `mo`, `ars`) strips to empty and is a pure decoy word *(one exception: single circled `(a)` = `"a"` in `"see a girl"` on Page 4)*.

### Classic 2020 Stumpers Explained Instantly
- `c^ d e@ f g=` (Page 3) → strip `cd` / `fg` → `e` = **`I`**
- `r@ p e^ o= m=` (Page 5 ×3) & `l m h q a` (Page 4 ×4) → strip 2 left / 2 right → `e` / `h` = **`I`**
- `w u (o) o (o) (o) x l m` (Page 4) → strip `wu` / `lm` → `(o) o (o) (o) x` = **`PUPPY`**
- `b r (a) a q s g u q^ m` (Page 4) → strip `br` / `qm` → `(a) a q s g u` = **`BERTHA`**
- `a^ i a_ a= a_ (r)` (Page 3) → strip `ai` / `ar` → `a_ a=` = **`BE`** *(spotted by independent solver Andrew Sabo!)*

---

## 2. Decoded Plaintexts

### Page 4 (Complete, 44/44 words)
> *"I am in love again this time. It is with Bertha. Before I loved Edith, now it's Bertha. I really love her — but I thought I loved Edith. It must be puppy love. Every time I see a girl, I fall in love with her."*

*(Bertha Goodman—his cousin whom he was teaching English on the very same page—married him six years later in 1928 and remained his lifelong partner.)*

### Page 5 (Complete, 19/19 words)
> *"I think I am in love with 'C.' [or unshifted 'B.']. I have quit jerking off. I haven't done it for months."*

### Page 3 (Main Narrative, 58/58 verified words)
*(Opening Lines 1–3, partially run-together: `"This ... first ... writing confidentially ... it."`)*
> *"I am in love with Edith: of course, it is only sex attraction. She is very pretty though: [I] really do like her. She is [a] very nice girl. I don't know for sure whether she likes me or not. I hope she does. I am getting to be too sensuous. I always have [a] hard on."*

*(Update Dec 28, 2026: Thanks to independent solver **Andrew Sabo**—who solved the diary one day later—for spotting that the token between `emsirg` ("to") and `(o)vsiikb` ("too") on Page 3 Line 15 is 6-letter `a^ i a_ a= a_ (r)` rather than a 4-letter dummy `aaaa`, decoding under the same underline/circle collision rule (`a_ a=`) to **`BE`** → `"I am getting to be too sensuous."`)*

See [`TRANSCRIPT.md`](TRANSCRIPT.md) for the complete word-by-word ciphertext → core → plaintext breakdown across all five pages, including transparent flags for every minor teenage slip and unconfirmed fragment.

---

## 3. Reproducible Verification

Run the zero-dependency Python script locally:

```bash
python3 verify_maslow_crack.py
```

On macOS/Linux with `/usr/share/dict/words`, it reproduces:
- **121/121 (100.0%)** exact deterministic word matches across Pages 3, 4, and 5;
- **104/104 (100.0%)** multi-letter decoded words matching standard English dictionary entries, versus a mean of `17.69 ± 5.81` (max `44/104`) across 10,000 random structured bijections (`z = +14.87σ`, `0/10,000` random trials matched).
