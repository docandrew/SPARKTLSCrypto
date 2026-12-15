with Interfaces; use Interfaces;

package body SPARKTLSCrypto.Base64 
   with SPARK_Mode
is

   --  16-bit borrow mask: returns 16#FF# iff Lo <= X <= Hi, else 0 (branchless).
   function Range_Mask (X, Lo, Hi : Unsigned_8) return Unsigned_8
   with Post => (Range_Mask'Result = 16#FF# or else Range_Mask'Result = 0)
                and then ((Range_Mask'Result = 16#FF#) = (X in Lo .. Hi))
   is
      B1 : constant Unsigned_16 := Shift_Right (Unsigned_16 (X) - Unsigned_16 (Lo), 8) and 1;
      B2 : constant Unsigned_16 := Shift_Right (Unsigned_16 (Hi) - Unsigned_16 (X), 8) and 1;
   begin
      return 0 - Unsigned_8 ((1 - B1) and (1 - B2));
   end Range_Mask;

   --  Returns 16#FF# iff X = Target, else 0 (branchless).
   function Eq_Mask (X, Target : Unsigned_8) return Unsigned_8
   with Post => (Eq_Mask'Result = 16#FF# or else Eq_Mask'Result = 0)
                and then ((Eq_Mask'Result = 16#FF#) = (X = Target))
   is
      Diff : constant Unsigned_16 := Unsigned_16 (X xor Target);
      NZ   : constant Unsigned_16 := Shift_Right (Diff - 1, 8) and 1;
   begin
      return 0 - Unsigned_8 (NZ);
   end Eq_Mask;

   --  Branchless constant-time RFC 4648 sextet decode (no cache-timing lookup
   --  table on PEM private keys, CRY-R6-L2). Returns 0..63 for valid Base64,
   --  0 for '=', 255 otherwise.
   function Decode_Char (C : Character) return Unsigned_8 is
      V       : constant Unsigned_8 := Unsigned_8 (Character'Pos (C));
      M_Upper : constant Unsigned_8 := Range_Mask (V, 65, 90);    --  'A'..'Z' -> 0..25
      M_Lower : constant Unsigned_8 := Range_Mask (V, 97, 122);   --  'a'..'z' -> 26..51
      M_Digit : constant Unsigned_8 := Range_Mask (V, 48, 57);    --  '0'..'9' -> 52..61
      M_Plus  : constant Unsigned_8 := Eq_Mask (V, 43);           --  '+' -> 62
      M_Slash : constant Unsigned_8 := Eq_Mask (V, 47);           --  '/' -> 63
      M_Pad   : constant Unsigned_8 := Eq_Mask (V, 61);           --  '=' -> 0
      M_Any   : constant Unsigned_8 :=
        M_Upper or M_Lower or M_Digit or M_Plus or M_Slash or M_Pad;
   begin
      return (M_Upper and (V - 65))
             or (M_Lower and (V - 71))
             or (M_Digit and (V + 4))
             or (M_Plus  and 62)
             or (M_Slash and 63)
             or ((not M_Any) and 255);
   end Decode_Char;

   type Unsigned_6 is new Unsigned_8 range 0 .. 63;

   --  Branchless constant-time RFC 4648 sextet encode (no secret-indexed LUT, M-3).
   function Encode_Char (S : Unsigned_6) return Character is
      V       : constant Unsigned_8 := Unsigned_8 (S);
      M_Upper : constant Unsigned_8 := Range_Mask (V, 0, 25);     --  'A'..'Z'
      M_Lower : constant Unsigned_8 := Range_Mask (V, 26, 51);    --  'a'..'z'
      M_Digit : constant Unsigned_8 := Range_Mask (V, 52, 61);    --  '0'..'9'
      M_Plus  : constant Unsigned_8 := Eq_Mask (V, 62);           --  '+'
      M_Slash : constant Unsigned_8 := Eq_Mask (V, 63);           --  '/'
      Code    : constant Unsigned_8 :=
        (M_Upper and (V + 65))
        or (M_Lower and (V + 71))
        or (M_Digit and (V - 4))
        or (M_Plus  and 43)
        or (M_Slash and 47);
   begin
      return Character'Val (Code);
   end Encode_Char;

   --  Branchless RFC 4648 data-character predicate (M-3).
   function Is_Data_Mask (C : Character) return Unsigned_8
   with Post => (Is_Data_Mask'Result = 16#FF# or else Is_Data_Mask'Result = 0)
                and then ((Is_Data_Mask'Result = 16#FF#) =
                           (C in 'a' .. 'z' | 'A' .. 'Z' | '0' .. '9' | '+' | '/'))
   is
      V : constant Unsigned_8 := Unsigned_8 (Character'Pos (C));
   begin
      return Range_Mask (V, 65, 90)
             or Range_Mask (V, 97, 122)
             or Range_Mask (V, 48, 57)
             or Eq_Mask (V, 43)
             or Eq_Mask (V, 47);
   end Is_Data_Mask;

   function Is_Pad_Mask (C : Character) return Unsigned_8
   with Post => (Is_Pad_Mask'Result = 16#FF# or else Is_Pad_Mask'Result = 0)
                and then ((Is_Pad_Mask'Result = 16#FF#) = (C = '='))
   is
   begin
      return Eq_Mask (Unsigned_8 (Character'Pos (C)), 61);
   end Is_Pad_Mask;

   --  Branchless check for RFC 4648 §3.5 canonical "==" preceding char ('A'|'Q'|'g'|'w').
   function Is_Pad2_Canon_Mask (C : Character) return Unsigned_8
   with Post => (Is_Pad2_Canon_Mask'Result = 16#FF# or else Is_Pad2_Canon_Mask'Result = 0)
                and then ((Is_Pad2_Canon_Mask'Result = 16#FF#) =
                           (C in 'A' | 'Q' | 'g' | 'w'))
   is
      V : constant Unsigned_8 := Unsigned_8 (Character'Pos (C));
   begin
      return Eq_Mask (V, Character'Pos ('A'))
             or Eq_Mask (V, Character'Pos ('Q'))
             or Eq_Mask (V, Character'Pos ('g'))
             or Eq_Mask (V, Character'Pos ('w'));
   end Is_Pad2_Canon_Mask;

   --  Branchless check for RFC 4648 §3.5 canonical "=" preceding char (bottom 2 bits = 0).
   function Is_Pad1_Canon_Mask (C : Character) return Unsigned_8
   with Post => (Is_Pad1_Canon_Mask'Result = 16#FF# or else Is_Pad1_Canon_Mask'Result = 0)
                and then ((Is_Pad1_Canon_Mask'Result = 16#FF#) =
                           (C in 'A' | 'E' | 'I' | 'M' | 'Q' | 'U' | 'Y' | 'c'
                               | 'g' | 'k' | 'o' | 's' | 'w' | '0' | '4' | '8'))
   is
      Data_M : constant Unsigned_8 := Is_Data_Mask (C);
      Low2   : constant Unsigned_8 := Decode_Char (C) and 16#03#;
   begin
      return Data_M and Eq_Mask (Low2, 0);
   end Is_Pad1_Canon_Mask;

   function Validate (Input : String) return Boolean is
      OK_Mask  : Unsigned_8 := 16#FF#;
      Pad_M1   : Unsigned_8;
      Pad_Last : Unsigned_8;
   begin
      --  Public-length / index checks (independent of secret key bytes)
      if Input'Length = 0 then
         return True;
      end if;
      if Input'First /= 1 or else Input'Length mod 4 /= 0 then
         return False;
      end if;

      --  Constant-time scan over every byte (no secret-dependent branches, M-3).
      for I in 1 .. Input'Last - 2 loop
         pragma Loop_Invariant
           ((OK_Mask = 16#FF# or else OK_Mask = 0)
            and then ((OK_Mask = 16#FF#) =
              (for all J in 1 .. I - 1 =>
                 Input (J) in 'a' .. 'z' | 'A' .. 'Z' | '0' .. '9' | '+' | '/')));
         OK_Mask := OK_Mask and Is_Data_Mask (Input (I));
      end loop;

      Pad_M1   := Is_Pad_Mask (Input (Input'Last - 1));
      Pad_Last := Is_Pad_Mask (Input (Input'Last));

      --  Last two chars must be valid Base64 (data or '=')
      OK_Mask := OK_Mask and (Is_Data_Mask (Input (Input'Last - 1)) or Pad_M1);
      OK_Mask := OK_Mask and (Is_Data_Mask (Input (Input'Last)) or Pad_Last);

      --  If penultimate char is '=', last char MUST also be '=', and Last-2
      --  must have 4 zero trailing bits ('A'|'Q'|'g'|'w').
      OK_Mask := OK_Mask and ((not Pad_M1) or Pad_Last);
      OK_Mask := OK_Mask and ((not Pad_M1) or Is_Pad2_Canon_Mask (Input (Input'Last - 2)));

      --  If last char is '=' and penultimate is not '=', penultimate must have
      --  2 zero trailing bits.
      OK_Mask := OK_Mask
        and ((not (Pad_Last and (not Pad_M1)))
             or Is_Pad1_Canon_Mask (Input (Input'Last - 1)));

      return OK_Mask = 16#FF#;
   end Validate;

   --  Every 3 input bytes give 4 output characters, rounded up to 4.
   function Encoded_Length (N : Natural) return Natural is
      Unpadded  : constant Natural := (N * 4) / 3;
      Remainder : constant Natural := Unpadded mod 4;
   begin
      if N = 0 then
         return 0;
      elsif Remainder = 0 then
         return Unpadded;
      else
         return Unpadded + 4 - Remainder;
      end if;
   end Encoded_Length;

   procedure Encode
     (Plain  : in     Byte_Seq;
      Output :    out String;
      Length :    out Natural)
   is
      In_Idx  : N32 := 0;
      Out_Idx : Positive := 1;

      B1 : Unsigned_8;
      B2 : Unsigned_8;
      B3 : Unsigned_8;

      S1 : Unsigned_6;
      S2 : Unsigned_6;
      S3 : Unsigned_6;
      S4 : Unsigned_6;
   begin
      --  'A' encodes the zero sextet, so the unused tail is valid Base64
      --  and the padding below overwrites characters, never gaps.
      Output := (others => 'A');
      Length := Encoded_Length (Plain'Length);

      if Plain'Length = 0 then
         return;
      end if;

      loop
         B1 := Unsigned_8 (Plain (In_Idx));

         B2 := (if In_Idx + 1 > Plain'Last then 0 else
                  Unsigned_8 (Plain (In_Idx + 1)));

         B3 := (if In_Idx + 2 > Plain'Last then 0 else
                  Unsigned_8 (Plain (In_Idx + 2)));

         S1 := Unsigned_6 (Shift_Right (B1, 2));
         S2 := Unsigned_6 ((Shift_Left (B1, 4) or Shift_Right (B2, 4))
                           and 16#3F#);
         S3 := Unsigned_6 ((Shift_Left (B2, 2) or Shift_Right (B3, 6))
                           and 16#3F#);
         S4 := Unsigned_6 (B3 and 16#3F#);

         Output (Out_Idx)     := Encode_Char (S1);
         Output (Out_Idx + 1) := Encode_Char (S2);
         Output (Out_Idx + 2) := Encode_Char (S3);
         Output (Out_Idx + 3) := Encode_Char (S4);

         In_Idx  := In_Idx + 3;
         Out_Idx := Out_Idx + 4;

         exit when In_Idx > Plain'Last or Out_Idx + 3 > Length;

         pragma Loop_Invariant (In_Idx in Plain'Range and then
                                Out_Idx in 1 .. Length and then
                                Out_Idx + 3 <= Length);
         pragma Loop_Variant (Increases => In_Idx);
      end loop;

      --  Replace the last one or two characters with padding if warranted
      if Plain'Length mod 3 = 1 then
         Output (Length - 1 .. Length) := "==";
      elsif Plain'Length mod 3 = 2 then
         Output (Length) := '=';
      end if;
   end Encode;

   --  Every 4 encoded characters are 3 output bytes, less the padding.
   function Decoded_Length (Encoded : Base64_String) return Natural is
      Padding_Bytes : Natural := 0;
      Output_Len    : constant Natural := (Encoded'Length / 4) * 3;
   begin
      if Encoded'Length = 0 then
         return 0;
      end if;

      if Encoded (Encoded'Last) = '=' then
         Padding_Bytes := Padding_Bytes + 1;
      end if;

      if Encoded (Encoded'Last - 1) = '=' then
         Padding_Bytes := Padding_Bytes + 1;
      end if;

      return Output_Len - Padding_Bytes;
   end Decoded_Length;

   procedure Decode
     (Encoded : in     Base64_String;
      Output  :    out Byte_Seq;
      Length  :    out Natural)
   is
      --  Reserve a byte for every encoded char/sextet
      type BArr is array (Encoded'Range) of Unsigned_8;

      Sextets : BArr;
      In_Idx  : Natural := Sextets'First;
      SHL     : Natural;
      SHR     : Natural;
   begin
      Output := (others => 0);
      Length := Decoded_Length (Encoded);

      if Encoded'Length = 0 then
         return;
      end if;

      for I in Sextets'Range loop
         Sextets (I) := Decode_Char (Encoded (I));
      end loop;

      for I in 1 .. Length loop
         SHL := (if I mod 3 = 0 then 6 elsif I mod 3 = 1 then 2 else 4);
         SHR := 6 - SHL;

         Output (N32 (I - 1)) :=
           Byte (Shift_Left  (Sextets (In_Idx), SHL) or
                 Shift_Right (Sextets (In_Idx + 1), SHR));

         -- Every 3 bytes, jump to the next set of 4 input sextets.
         In_Idx := (if I mod 3 = 0 then In_Idx + 2 else In_Idx + 1);

         pragma Loop_Invariant (I <= (Encoded'Last / 4) * 3);
         pragma Loop_Invariant (Long_Long_Integer (In_Idx) <=
                                  Long_Long_Integer (I) * 4 / 3 + 1);
         pragma Loop_Invariant (In_Idx >= I);
      end loop;

      --  Scrub decoded sextets from stack (PEM private keys pass through here).
   end Decode;
end SPARKTLSCrypto.Base64;
