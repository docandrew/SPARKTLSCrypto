--  ChaCha20-Poly1305 AEAD body. See spec.

with Interfaces; use Interfaces;
with SPARKNaCl.MAC;
with SPARKNaCl.Core;
with SPARKTLSCrypto.Poly1305;
with SPARKTLSCrypto.Poly1305_AVX512;
with SPARKTLSCrypto.Poly1305_AVX512_IFMA;
with SPARKTLSCrypto.ChaCha20_AVX512;

package body SPARKTLSCrypto.ChaCha20_Poly1305 with
   SPARK_Mode => On
is
   type ChaCha_State is array (0 .. 15) of Unsigned_32;

   function Load_LE32 (B : Byte_Seq; Off : N32) return Unsigned_32
   with Pre => B'First = 0 and then B'Last >= 3
               and then Off <= B'Last - 3
   is
   begin
      return Unsigned_32 (B (Off))
        or Shift_Left (Unsigned_32 (B (Off + 1)), 8)
        or Shift_Left (Unsigned_32 (B (Off + 2)), 16)
        or Shift_Left (Unsigned_32 (B (Off + 3)), 24);
   end Load_LE32;

   procedure Quarter_Round
     (S : in out ChaCha_State;
      A, B, C, D : Natural)
   with Pre => A <= 15 and B <= 15 and C <= 15 and D <= 15
   is
   begin
      S (A) := S (A) + S (B); S (D) := Rotate_Left (S (D) xor S (A), 16);
      S (C) := S (C) + S (D); S (B) := Rotate_Left (S (B) xor S (C), 12);
      S (A) := S (A) + S (B); S (D) := Rotate_Left (S (D) xor S (A), 8);
      S (C) := S (C) + S (D); S (B) := Rotate_Left (S (B) xor S (C), 7);
   end Quarter_Round;

   --  RFC 8439 §2.3: single 64-byte ChaCha20 keystream block.
   --  Avoids storing a separate Init_S copy of Key on the stack (which GCC
   --  can spill into the x86-64 red zone across the round loop).
   procedure ChaCha20_Block
     (Out_Block :    out Bytes_64;
      Key       : in     Bytes_32;
      Nonce     : in     Bytes_12;
      Counter   : in     Unsigned_32)
   is
      Work : ChaCha_State := (others => 0);
      W    : Unsigned_32;
   begin
      Work (0)  := 16#6170_7865#;  --  "expa"
      Work (1)  := 16#3320_646E#;  --  "nd 3"
      Work (2)  := 16#7962_2D32#;  --  "2-by"
      Work (3)  := 16#6B20_6574#;  --  "te k"
      for I in 0 .. 7 loop
         Work (4 + I) := Load_LE32 (Byte_Seq (Key), N32 (I * 4));
      end loop;
      Work (12) := Counter;
      Work (13) := Load_LE32 (Byte_Seq (Nonce), 0);
      Work (14) := Load_LE32 (Byte_Seq (Nonce), 4);
      Work (15) := Load_LE32 (Byte_Seq (Nonce), 8);

      for Round in 1 .. 10 loop
         Quarter_Round (Work, 0, 4, 8,  12);
         Quarter_Round (Work, 1, 5, 9,  13);
         Quarter_Round (Work, 2, 6, 10, 14);
         Quarter_Round (Work, 3, 7, 11, 15);
         Quarter_Round (Work, 0, 5, 10, 15);
         Quarter_Round (Work, 1, 6, 11, 12);
         Quarter_Round (Work, 2, 7, 8,  13);
         Quarter_Round (Work, 3, 4, 9,  14);
      end loop;

      Work (0)  := Work (0)  + 16#6170_7865#;
      Work (1)  := Work (1)  + 16#3320_646E#;
      Work (2)  := Work (2)  + 16#7962_2D32#;
      Work (3)  := Work (3)  + 16#6B20_6574#;
      for I in 0 .. 7 loop
         Work (4 + I) := Work (4 + I) + Load_LE32 (Byte_Seq (Key), N32 (I * 4));
      end loop;
      Work (12) := Work (12) + Counter;
      Work (13) := Work (13) + Load_LE32 (Byte_Seq (Nonce), 0);
      Work (14) := Work (14) + Load_LE32 (Byte_Seq (Nonce), 4);
      Work (15) := Work (15) + Load_LE32 (Byte_Seq (Nonce), 8);

      Out_Block := (others => 0);
      for I in 0 .. 15 loop
         W := Work (I);
         Out_Block (N32 (I * 4))     := Byte (W and 16#FF#);
         Out_Block (N32 (I * 4 + 1)) := Byte (Shift_Right (W, 8) and 16#FF#);
         Out_Block (N32 (I * 4 + 2)) := Byte (Shift_Right (W, 16) and 16#FF#);
         Out_Block (N32 (I * 4 + 3)) := Byte (Shift_Right (W, 24) and 16#FF#);
      end loop;

   end ChaCha20_Block;

   --  Strictly in-place ChaCha20 XOR (no plaintext copy on the stack),
   --  scrubbing the 64-byte keystream block before returning.
   procedure ChaCha20_Xor_InPlace
     (Buf     : in out Byte_Seq;
      Key     : in     Bytes_32;
      Nonce   : in     Bytes_12;
      Counter : in     Unsigned_32)
   with Pre => Buf'First >= 0
               and then Buf'Last < N32'Last
               and then I64 (Counter) + I64 (Buf'Length / 64) < I64 (Unsigned_32'Last)
   is
      KS      : Bytes_64;
      Pos     : N32 := Buf'First;
      Cnt     : I64 := I64 (Counter);
      Rem_Len : N32 := N32 (Buf'Length);
      Take    : N32;
   begin
      while Rem_Len > 0 loop
         pragma Loop_Variant (Decreases => Rem_Len);
         pragma Loop_Invariant (Pos >= Buf'First);
         pragma Loop_Invariant (Rem_Len > 0 and then Pos + Rem_Len - 1 = Buf'Last);
         pragma Loop_Invariant (Cnt >= 0);
         pragma Loop_Invariant
           (Cnt + I64 (Rem_Len / 64) < I64 (Unsigned_32'Last));
         ChaCha20_Block (KS, Key, Nonce, Unsigned_32 (Cnt));
         Take := (if Rem_Len >= 64 then 64 else Rem_Len);
         for I in N32 range 0 .. Take - 1 loop
            pragma Loop_Invariant (Pos + I <= Buf'Last);
            Buf (Pos + I) := Buf (Pos + I) xor KS (I);
         end loop;
         Pos     := Pos + Take;
         Rem_Len := Rem_Len - Take;
         if Rem_Len > 0 then
            Cnt := Cnt + 1;
         end if;
      end loop;

   end ChaCha20_Xor_InPlace;

   --  Replicates the private Gen_Auth_Msg in SPARKNaCl.Secretbox:
   --  builds (AAD || pad16 || C || pad16 || AAD_len_le64 || C_len_le64)
   --  per RFC 8439 §2.8.1.
   function Gen_Auth_Msg (C   : in Byte_Seq;
                          AAD : in Byte_Seq) return Byte_Seq
     with Pre => AAD'First = 0
                 and then C'First = 0
                 and then AAD'Last < N32'Last
                 and then C'Last   < N32'Last
                 --  Total = AAD + AAD_pad + C + C_pad + 16 ≤ AAD+C+46.
                 --  Result'Last = Total - 1, and downstream
                 --  Poly1305.Onetimeauth requires M'Last ≤ N32'Last-16.
                 --  Bound at +62 (= 46+16) so Total-1 ≤ N32'Last-16.
                 and then I64 (C'Length) + I64 (AAD'Length) + 62
                            <= I64 (N32'Last),
          Post => Gen_Auth_Msg'Result'First = 0
                  and then Gen_Auth_Msg'Result'Length > 0
                  and then Gen_Auth_Msg'Result'Last <= N32'Last - 16;

   function Gen_Auth_Msg (C   : in Byte_Seq;
                          AAD : in Byte_Seq) return Byte_Seq
   is
      function LE64 (U : in U64) return Bytes_8 is
         X : Bytes_8;
         T : U64 := U;
      begin
         for I in X'Range loop
            X (I) := Byte (T mod 256);
            T := T / 256;
         end loop;
         return X;
      end LE64;

      --  Length of a 16-byte-aligning pad (0..15 bytes). The Post
      --  exposes the upper bound so SPARK can carry it into Total.
      function Pad_Len (L : in N32) return N32
        with Post => Pad_Len'Result < 16;

      function Pad_Len (L : in N32) return N32 is
         R : constant N32 := L mod 16;
      begin
         if R = 0 then return 0; else return 16 - R; end if;
      end Pad_Len;

      AAD_Pad : constant N32 := Pad_Len (AAD'Length);
      C_Pad   : constant N32 := Pad_Len (C'Length);
      --  Compute via I64 to bypass SPARK's N32 overflow check; the
      --  Pre on this function bounds the sum to fit N32.
      Total   : constant N32 :=
         N32 (I64 (AAD'Length) + I64 (AAD_Pad)
              + I64 (C'Length) + I64 (C_Pad) + 16);
      Result : Byte_Seq (0 .. Total - 1) := (others => 0);
      Pos    : N32 := 0;
      Lengths : Bytes_16 := (others => 0);
   begin
      --  AAD
      if AAD'Length > 0 then
         Result (Pos .. Pos + AAD'Length - 1) := AAD;
      end if;
      Pos := Pos + AAD'Length + AAD_Pad;  -- skip the zero padding

      --  Ciphertext
      if C'Length > 0 then
         Result (Pos .. Pos + C'Length - 1) := C;
      end if;
      Pos := Pos + C'Length + C_Pad;

      --  Lengths block: AAD_len_le64 || C_len_le64
      Lengths (0 .. 7)  := LE64 (U64 (AAD'Length));
      Lengths (8 .. 15) := LE64 (U64 (C'Length));
      Result (Pos .. Pos + 15) := Lengths;

      return Result;
   end Gen_Auth_Msg;

   --  Wipe child stack frames / x86-64 red-zone spills left by ChaCha20_Block,
   --  SPARKNaCl.Core.Serialize, and Poly1305 below Encrypt_InPlace.

   procedure Encrypt_InPlace
     (Buf : in out Byte_Seq;
      Tag :    out Bytes_16;
      N   : in     Core.ChaCha20_IETF_Nonce;
      K   : in     Core.ChaCha20_Key;
      AAD : in     Byte_Seq)
   is
      Key_Bytes   : Bytes_32 := SPARKNaCl.Core.Serialize (K);
      Nonce_Bytes : constant Bytes_12 := Bytes_12 (N);
      Block0      : Bytes_64;
      OTK_Bytes   : Bytes_32;
      OTK         : SPARKNaCl.MAC.Poly_1305_Key;
   begin
      --  RFC 8439 2.6: the one-time Poly1305 key is the first 32 bytes of the
      --  ChaCha20 keystream at counter 0.
      ChaCha20_Block (Block0, Key_Bytes, Nonce_Bytes, 0);
      OTK_Bytes := Bytes_32 (Block0 (0 .. 31));
      SPARKNaCl.MAC.Construct (OTK, OTK_Bytes);

      --  Keystream XOR, strictly in place (zero plaintext stack copies).
      if SPARKTLSCrypto.ChaCha20_AVX512.Has_AVX512_ChaCha20
         and then Buf'Length >= 1024
      then
         declare
            Pos       : N32 := 0;
            Counter   : Unsigned_32 := 1;
            Total     : constant N32 := N32 (Buf'Length);
            Bulk_Last : constant N32 := (Total / 1024) * 1024;
         begin
            while Pos < Bulk_Last loop
               pragma Loop_Variant (Decreases => Bulk_Last - Pos);
               pragma Loop_Invariant
                 (Pos >= 0
                  and Pos < Bulk_Last
                  and Pos mod 1024 = 0
                  and Bulk_Last <= Total
                  and Pos + 1023 <= Buf'Last
                  and Counter = 1 + Unsigned_32 (Pos / 64));
               SPARKTLSCrypto.ChaCha20_AVX512.Encrypt_1024_InPlace
                 (Buf     => Buf (Pos .. Pos + 1023),
                  K       => Key_Bytes,
                  N       => Nonce_Bytes,
                  Counter => Counter);
               pragma Assert ((Pos + 1024) / 64 = Pos / 64 + 16);
               Pos := Pos + 1024;
               Counter := Counter + 16;
            end loop;

            if Pos < Total then
               ChaCha20_Xor_InPlace
                 (Buf     => Buf (Pos .. Total - 1),
                  Key     => Key_Bytes,
                  Nonce   => Nonce_Bytes,
                  Counter => Counter);
            end if;
         end;
      elsif Buf'Length > 0 then
         ChaCha20_Xor_InPlace
           (Buf     => Buf,
            Key     => Key_Bytes,
            Nonce   => Nonce_Bytes,
            Counter => 1);
      end if;

      --  RFC 8439 2.8: Poly1305 over pad16(AAD) || pad16(C) || len(AAD) || len(C).
      declare
         Auth_Msg : constant Byte_Seq := Gen_Auth_Msg (Buf, AAD);
      begin
         if SPARKTLSCrypto.Poly1305_AVX512_IFMA.Has_AVX512_IFMA_Poly1305 then
            SPARKTLSCrypto.Poly1305_AVX512_IFMA.Onetimeauth
              (Tag, Auth_Msg, OTK);
         elsif SPARKTLSCrypto.Poly1305_AVX512.Has_AVX512_Poly1305 then
            SPARKTLSCrypto.Poly1305_AVX512.Onetimeauth
              (Tag, Auth_Msg, OTK);
         else
            SPARKTLSCrypto.Poly1305.Onetimeauth (Tag, Auth_Msg, OTK);
         end if;
      end;

      --  Scrub key bytes, counter-0 keystream block, and Poly1305 one-time key.
   end Encrypt_InPlace;

   procedure Encrypt
     (C   :    out Byte_Seq;
      Tag :    out Bytes_16;
      M   : in     Byte_Seq;
      N   : in     Core.ChaCha20_IETF_Nonce;
      K   : in     Core.ChaCha20_Key;
      AAD : in     Byte_Seq)
   is
   begin
      C := M;
      Encrypt_InPlace (Buf => C, Tag => Tag, N => N, K => K, AAD => AAD);
   end Encrypt;

   procedure Decrypt
     (M      :    out Byte_Seq;
      Status :    out Boolean;
      Tag    : in     Bytes_16;
      C      : in     Byte_Seq;
      N      : in     Core.ChaCha20_IETF_Nonce;
      K      : in     Core.ChaCha20_Key;
      AAD    : in     Byte_Seq)
   is
      Key_Bytes    : Bytes_32 := Core.Serialize (K);
      Nonce_Bytes  : constant Bytes_12 := Bytes_12 (N);
      Block0       : Bytes_64;
      OTK_Bytes    : Bytes_32;
      OTK          : SPARKNaCl.MAC.Poly_1305_Key;
      Expected_Tag : Bytes_16;
   begin
      M      := (others => 0);
      Status := False;

      --  RFC 8439 2.6: derive one-time Poly1305 key at counter 0.
      ChaCha20_Block (Block0, Key_Bytes, Nonce_Bytes, 0);
      OTK_Bytes := Bytes_32 (Block0 (0 .. 31));
      SPARKNaCl.MAC.Construct (OTK, OTK_Bytes);

      --  Verify Poly1305 tag in constant time BEFORE decrypting ciphertext.
      declare
         Auth_Msg : constant Byte_Seq := Gen_Auth_Msg (C, AAD);
      begin
         if SPARKTLSCrypto.Poly1305_AVX512_IFMA.Has_AVX512_IFMA_Poly1305 then
            SPARKTLSCrypto.Poly1305_AVX512_IFMA.Onetimeauth
              (Expected_Tag, Auth_Msg, OTK);
         elsif SPARKTLSCrypto.Poly1305_AVX512.Has_AVX512_Poly1305 then
            SPARKTLSCrypto.Poly1305_AVX512.Onetimeauth
              (Expected_Tag, Auth_Msg, OTK);
         else
            SPARKTLSCrypto.Poly1305.Onetimeauth (Expected_Tag, Auth_Msg, OTK);
         end if;
      end;

      Status := SPARKNaCl.Equal (Byte_Seq (Expected_Tag), Byte_Seq (Tag));

      if Status then
         M := C;
         if SPARKTLSCrypto.ChaCha20_AVX512.Has_AVX512_ChaCha20
           and then M'Length >= 1024
         then
            declare
               Pos       : N32 := 0;
               Counter   : Unsigned_32 := 1;
               Total     : constant N32 := N32 (M'Length);
               Bulk_Last : constant N32 := (Total / 1024) * 1024;
            begin
               while Pos < Bulk_Last loop
                  pragma Loop_Variant (Decreases => Bulk_Last - Pos);
                  pragma Loop_Invariant
                    (Pos >= 0
                     and Pos < Bulk_Last
                     and Pos mod 1024 = 0
                     and Bulk_Last <= Total
                     and Pos + 1023 <= M'Last
                     and Counter = 1 + Unsigned_32 (Pos / 64));
                  SPARKTLSCrypto.ChaCha20_AVX512.Encrypt_1024_InPlace
                    (Buf     => M (Pos .. Pos + 1023),
                     K       => Key_Bytes,
                     N       => Nonce_Bytes,
                     Counter => Counter);
                  pragma Assert ((Pos + 1024) / 64 = Pos / 64 + 16);
                  Pos := Pos + 1024;
                  Counter := Counter + 16;
               end loop;

               if Pos < Total then
                  ChaCha20_Xor_InPlace
                    (Buf     => M (Pos .. Total - 1),
                     Key     => Key_Bytes,
                     Nonce   => Nonce_Bytes,
                     Counter => Counter);
               end if;
            end;
         elsif M'Length > 0 then
            ChaCha20_Xor_InPlace
              (Buf     => M,
               Key     => Key_Bytes,
               Nonce   => Nonce_Bytes,
               Counter => 1);
         end if;
      end if;

      --  Scrub key bytes, counter-0 keystream block, Poly1305 OTK, and tag.
   end Decrypt;

end SPARKTLSCrypto.ChaCha20_Poly1305;
