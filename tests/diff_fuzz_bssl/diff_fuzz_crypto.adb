--  BoringSSL Differential Fuzzer for SPARKTLSCrypto
--
--  Usage:
--    diff_fuzz_crypto <rsa|ecdsa|ecdhe|ed25519|aead|hash_kdf_mac|all> <iters>
--
--  Differentially tests SPARKTLSCrypto high-level primitives against
--  BoringSSL libcrypto on random, boundary, and adversarially mutated inputs:
--    1. rsa          : RSA-2048/3072 PKCS#1 v1.5 & RSA-PSS (SHA-256/384/512),
--                      CRT & plain sign/verify cross-check + mutated sigs
--    2. ecdsa        : P-256 & P-384 sign/verify cross-check + Hash=0/n/max,
--                      r=0/s=0/r>=n/s>=n, off-curve/infinity PKs, bit flips
--    3. ecdhe        : P-256, P-384, X25519 valid & adversarial peer points
--                      (bad prefixes, x>=p, y>=p, off-curve, infinity, low-order)
--    4. ed25519      : deterministic sign exact match + verify cross-check +
--                      non-canonical R/PK, S>=L, small-order points, bit flips
--    5. aead         : AES-128-GCM, AES-256-GCM (one-shot & prepared), and
--                      ChaCha20-Poly1305 across boundary/random lengths + tamper
--    6. hash_kdf_mac : SHA-1/256/384/512 (one-shot & random-split streaming),
--                      HMAC-SHA256/384, HKDF-SHA256/384, Poly1305, Base64

with Ada.Command_Line;
with Ada.Exceptions;
with Ada.Text_IO;             use Ada.Text_IO;
with Interfaces;              use Interfaces;
with Interfaces.C;            use Interfaces.C;
with System;

with SPARKNaCl;               use SPARKNaCl;
with SPARKNaCl.AES;
with SPARKNaCl.Core;
with SPARKNaCl.MAC;

with SPARKTLSCrypto.AES_GCM;
with SPARKTLSCrypto.Base64;
with SPARKTLSCrypto.ChaCha20_Poly1305;
with SPARKTLSCrypto.Ed25519;
with SPARKTLSCrypto.Hashing.SHA1;
with SPARKTLSCrypto.Hashing.SHA256;
with SPARKTLSCrypto.Hashing.SHA384;
with SPARKTLSCrypto.Hashing.SHA512;
with SPARKTLSCrypto.HKDF;
with SPARKTLSCrypto.HKDF384;
with SPARKTLSCrypto.HMAC384;
with SPARKTLSCrypto.MAC;
with SPARKTLSCrypto.P256;
with SPARKTLSCrypto.P256.ECDSA;
with SPARKTLSCrypto.P256.Point;
with SPARKTLSCrypto.P384.ECDSA;
with SPARKTLSCrypto.P384.Point;
with SPARKTLSCrypto.Poly1305;
with SPARKTLSCrypto.RFC6979;
with SPARKTLSCrypto.RSA;
with SPARKTLSCrypto.X25519;

procedure Diff_Fuzz_Crypto is

   ---------------------------------------------------------------------------
   --  BoringSSL C oracle bindings
   ---------------------------------------------------------------------------

   function Bssl_RSA_Keygen
     (Bits   : int;
      N_Out  : System.Address;
      D_Out  : System.Address;
      P_Out  : System.Address;
      Q_Out  : System.Address;
      DP_Out : System.Address;
      DQ_Out : System.Address;
      QI_Out : System.Address) return int
   with Import, Convention => C, External_Name => "bssl_rsa_keygen";

   function Bssl_RSA_Verify_PSS
     (Hash     : System.Address;
      Hash_Len : size_t;
      Hash_Alg : int;
      N_Buf    : System.Address;
      N_Len    : size_t;
      E_Val    : Unsigned_32;
      Sig      : System.Address;
      Sig_Len  : size_t) return int
   with Import, Convention => C, External_Name => "bssl_rsa_verify_pss";

   function Bssl_RSA_Verify_PKCS1
     (Hash     : System.Address;
      Hash_Len : size_t;
      Hash_Alg : int;
      N_Buf    : System.Address;
      N_Len    : size_t;
      E_Val    : Unsigned_32;
      Sig      : System.Address;
      Sig_Len  : size_t) return int
   with Import, Convention => C, External_Name => "bssl_rsa_verify_pkcs1";

   function Bssl_RSA_Sign_PSS
     (Hash        : System.Address;
      Hash_Len    : size_t;
      Hash_Alg    : int;
      N_Buf       : System.Address;
      N_Len       : size_t;
      E_Val       : Unsigned_32;
      D_Buf       : System.Address;
      P_Buf       : System.Address;
      Q_Buf       : System.Address;
      DP_Buf      : System.Address;
      DQ_Buf      : System.Address;
      QI_Buf      : System.Address;
      Sig_Out     : System.Address;
      Sig_Len_Out : access size_t) return int
   with Import, Convention => C, External_Name => "bssl_rsa_sign_pss";

   function Bssl_RSA_Sign_PKCS1
     (Hash        : System.Address;
      Hash_Len    : size_t;
      Hash_Alg    : int;
      N_Buf       : System.Address;
      N_Len       : size_t;
      E_Val       : Unsigned_32;
      D_Buf       : System.Address;
      P_Buf       : System.Address;
      Q_Buf       : System.Address;
      DP_Buf      : System.Address;
      DQ_Buf      : System.Address;
      QI_Buf      : System.Address;
      Sig_Out     : System.Address;
      Sig_Len_Out : access size_t) return int
   with Import, Convention => C, External_Name => "bssl_rsa_sign_pkcs1";

   function Bssl_ECDSA_Verify
     (Curve_Bits : int;
      Hash       : System.Address;
      Hash_Len   : size_t;
      Qx         : System.Address;
      Qy         : System.Address;
      R_Buf      : System.Address;
      S_Buf      : System.Address) return int
   with Import, Convention => C, External_Name => "bssl_ecdsa_verify";

   function Bssl_ECDSA_Sign
     (Curve_Bits : int;
      Hash       : System.Address;
      Hash_Len   : size_t;
      D_Buf      : System.Address;
      R_Out      : System.Address;
      S_Out      : System.Address) return int
   with Import, Convention => C, External_Name => "bssl_ecdsa_sign";

   function Bssl_ECDH
     (Curve_Bits : int;
      SK         : System.Address;
      Peer_Pub   : System.Address;
      Peer_Len   : size_t;
      SS_Out     : System.Address) return int
   with Import, Convention => C, External_Name => "bssl_ecdh";

   function Bssl_X25519
     (Out_Buf : System.Address;
      SK      : System.Address;
      PK      : System.Address) return int
   with Import, Convention => C, External_Name => "bssl_x25519";

   procedure Bssl_Ed25519_Keypair
     (Seed : System.Address;
      PK   : System.Address;
      SK   : System.Address)
   with Import, Convention => C, External_Name => "bssl_ed25519_keypair";

   function Bssl_Ed25519_Sign
     (Sig     : System.Address;
      Msg     : System.Address;
      Msg_Len : size_t;
      SK      : System.Address) return int
   with Import, Convention => C, External_Name => "bssl_ed25519_sign";

   function Bssl_Ed25519_Verify
     (Msg     : System.Address;
      Msg_Len : size_t;
      Sig     : System.Address;
      PK      : System.Address) return int
   with Import, Convention => C, External_Name => "bssl_ed25519_verify";

   function Bssl_AEAD_Seal
     (Alg       : int;
      Key       : System.Address;
      Key_Len   : size_t;
      Nonce     : System.Address;
      Nonce_Len : size_t;
      AAD       : System.Address;
      AAD_Len   : size_t;
      PT        : System.Address;
      PT_Len    : size_t;
      CT_Out    : System.Address;
      Tag_Out   : System.Address) return int
   with Import, Convention => C, External_Name => "bssl_aead_seal";

   function Bssl_AEAD_Open
     (Alg       : int;
      Key       : System.Address;
      Key_Len   : size_t;
      Nonce     : System.Address;
      Nonce_Len : size_t;
      AAD       : System.Address;
      AAD_Len   : size_t;
      CT        : System.Address;
      CT_Len    : size_t;
      Tag       : System.Address;
      PT_Out    : System.Address) return int
   with Import, Convention => C, External_Name => "bssl_aead_open";

   procedure Bssl_SHA1 (M : System.Address; Len : size_t; Out_B : System.Address)
   with Import, Convention => C, External_Name => "bssl_sha1";
   procedure Bssl_SHA256 (M : System.Address; Len : size_t; Out_B : System.Address)
   with Import, Convention => C, External_Name => "bssl_sha256";
   procedure Bssl_SHA384 (M : System.Address; Len : size_t; Out_B : System.Address)
   with Import, Convention => C, External_Name => "bssl_sha384";
   procedure Bssl_SHA512 (M : System.Address; Len : size_t; Out_B : System.Address)
   with Import, Convention => C, External_Name => "bssl_sha512";

   function Bssl_HMAC
     (Alg     : int;
      Key     : System.Address;
      Key_Len : size_t;
      M       : System.Address;
      M_Len   : size_t;
      Out_B   : System.Address) return int
   with Import, Convention => C, External_Name => "bssl_hmac";

   function Bssl_HKDF
     (Alg      : int;
      IKM      : System.Address;
      IKM_Len  : size_t;
      Salt     : System.Address;
      Salt_Len : size_t;
      Info     : System.Address;
      Info_Len : size_t;
      OKM      : System.Address;
      OKM_Len  : size_t) return int
   with Import, Convention => C, External_Name => "bssl_hkdf";

   procedure Bssl_Poly1305
     (Key : System.Address;
      M   : System.Address;
      Len : size_t;
      Tag : System.Address)
   with Import, Convention => C, External_Name => "bssl_poly1305";

   function Bssl_Base64_Decode
     (In_Buf  : System.Address;
      In_Len  : size_t;
      Out_Buf : System.Address;
      Max_Out : size_t;
      Out_Len : access size_t) return int
   with Import, Convention => C, External_Name => "bssl_base64_decode";

   function Bssl_Base64_Encode
     (In_Buf  : System.Address;
      In_Len  : size_t;
      Out_Buf : System.Address) return size_t
   with Import, Convention => C, External_Name => "bssl_base64_encode";

   function Bssl_RSA_Raw_Priv
     (EM      : System.Address;
      Len     : size_t;
      N_Buf   : System.Address;
      D_Buf   : System.Address;
      Sig_Out : System.Address) return int
   with Import, Convention => C, External_Name => "bssl_rsa_raw_priv";

   ---------------------------------------------------------------------------
   --  PRNG & Reporting
   ---------------------------------------------------------------------------

   RNG : Unsigned_64 := 16#CAFE_BABE_1337_9001#;

   function Next_U64 return Unsigned_64 is
   begin
      RNG := RNG xor Shift_Right (RNG, 12);
      RNG := RNG xor Shift_Left (RNG, 25);
      RNG := RNG xor Shift_Right (RNG, 27);
      return RNG * 16#2545_F491_4F6C_DD1D#;
   end Next_U64;

   function Rand_Mod (M : Natural) return Natural is
   begin
      if M <= 1 then return 0; end if;
      return Natural (Next_U64 mod Unsigned_64 (M));
   end Rand_Mod;

   procedure Fill_Rand (B : out Byte_Seq) is
      V : Unsigned_64 := 0;
      K : Natural := 0;
   begin
      for I in B'Range loop
         if K = 0 then
            V := Next_U64;
            K := 8;
         end if;
         B (I) := Byte (V and 16#FF#);
         V := Shift_Right (V, 8);
         K := K - 1;
      end loop;
   end Fill_Rand;

   function Addr_Or_Null (B : Byte_Seq) return System.Address is
   begin
      if B'Length = 0 then
         return System.Null_Address;
      else
         return B (B'First)'Address;
      end if;
   end Addr_Or_Null;

   Failures    : Natural := 0;
   Max_Reports : constant := 25;

   procedure Fail (Tag : String; Detail : String) is
   begin
      Failures := Failures + 1;
      if Failures <= Max_Reports then
         Put_Line ("DIVERGENCE [" & Tag & "]: " & Detail);
      end if;
   end Fail;

   function Hex_Prefix (B : Byte_Seq; Max_B : N32 := 16) return String is
      H : constant String := "0123456789abcdef";
      N : constant N32 := N32'Min (N32 (B'Length), Max_B);
      R : String (1 .. Natural (N) * 2);
   begin
      for I in 0 .. N - 1 loop
         declare
            V : constant Natural := Natural (B (B'First + I));
         begin
            R (Natural (I) * 2 + 1) := H (V / 16 + 1);
            R (Natural (I) * 2 + 2) := H (V mod 16 + 1);
         end;
      end loop;
      return R;
   end Hex_Prefix;

   procedure Mutate_Bytes (B : in out Byte_Seq) is
      Kind : constant Natural := Rand_Mod (8);
   begin
      if B'Length = 0 then return; end if;
      case Kind is
         when 0 | 1 | 2 =>
            --  Flip 1 random bit
            declare
               P : constant N32 := B'First + N32 (Rand_Mod (Natural (B'Length)));
               Bit : constant Unsigned_8 := Shift_Left (Unsigned_8 (1), Rand_Mod (8));
            begin
               B (P) := Byte (Unsigned_8 (B (P)) xor Bit);
            end;
         when 3 =>
            --  Flip first byte MSB or LSB
            B (B'First) := Byte (Unsigned_8 (B (B'First)) xor (if Rand_Mod (2) = 0 then 16#80# else 16#01#));
         when 4 =>
            --  Flip last byte
            B (B'Last) := Byte (Unsigned_8 (B (B'Last)) xor Shift_Left (Unsigned_8 (1), Rand_Mod (8)));
         when 5 =>
            B := (others => 0);
         when 6 =>
            B := (others => 16#FF#);
         when others =>
            --  Set to 1
            B := (others => 0);
            B (B'Last) := 1;
      end case;
   end Mutate_Bytes;

   ---------------------------------------------------------------------------
   --  Mode 1: RSA (PKCS#1 v1.5 & PSS SHA-256/384/512, CRT + Plain + Verify)
   ---------------------------------------------------------------------------

   procedure Fuzz_RSA (Iters : Natural) is
      use SPARKTLSCrypto.RSA;
      Bits_List : constant array (0 .. 1) of int := (2048, 3072);
      Evals     : Natural := 0;
      Signed    : Natural := 0;
   begin
      for K_Idx in Bits_List'Range loop
         declare
            Bits      : constant int := Bits_List (K_Idx);
            Mod_Len   : constant N32 := N32 (Bits / 8);
            Prime_Len : constant N32 := Mod_Len / 2;
            N_Buf     : Byte_Seq (0 .. Mod_Len - 1);
            D_Buf     : Byte_Seq (0 .. Mod_Len - 1);
            P_Buf     : Byte_Seq (0 .. Prime_Len - 1);
            Q_Buf     : Byte_Seq (0 .. Prime_Len - 1);
            DP_Buf    : Byte_Seq (0 .. Prime_Len - 1);
            DQ_Buf    : Byte_Seq (0 .. Prime_Len - 1);
            QI_Buf    : Byte_Seq (0 .. Prime_Len - 1);
            CRT       : CRT_Params := No_CRT;
            Gen_OK    : int;
            Per_Key   : constant Natural := Natural'Max (10, Iters / 2);
         begin
            Gen_OK := Bssl_RSA_Keygen
              (Bits, N_Buf (0)'Address, D_Buf (0)'Address,
               P_Buf (0)'Address, Q_Buf (0)'Address,
               DP_Buf (0)'Address, DQ_Buf (0)'Address, QI_Buf (0)'Address);
            if Gen_OK /= 1 then
               Fail ("RSA_KEYGEN", "BoringSSL keygen failed for" & Bits'Image);
               return;
            end if;
            CRT.Valid     := True;
            CRT.Prime_Len := Prime_Len;
            CRT.P (0 .. Prime_Len - 1)    := P_Buf;
            CRT.Q (0 .. Prime_Len - 1)    := Q_Buf;
            CRT.DP (0 .. Prime_Len - 1)   := DP_Buf;
            CRT.DQ (0 .. Prime_Len - 1)   := DQ_Buf;
            CRT.QInv (0 .. Prime_Len - 1) := QI_Buf;

            for It in 1 .. Per_Key loop
               declare
                  Alg_Id   : constant Natural := Rand_Mod (3);  --  0=256, 1=384, 2=512
                  PSS_Alg  : constant PSS_Hash :=
                    (case Alg_Id is when 0 => PSS_SHA256, when 1 => PSS_SHA384, when others => PSS_SHA512);
                  H_Len    : constant N32 := PSS_Hash_Length (PSS_Alg);
                  Hash     : Byte_Seq (0 .. H_Len - 1);
                  Salt     : Byte_Seq (0 .. H_Len - 1);
                  Blind    : Bytes_16;
                  S_Sig    : Byte_Seq (0 .. Mod_Len - 1);
                  S_SigLen : N32;
                  S_OK     : Boolean;
                  B_Sig    : Byte_Seq (0 .. Mod_Len - 1);
                  B_SigLen : aliased size_t := 0;
                  B_OK     : int;
                  Mut_Sig  : Byte_Seq (0 .. Mod_Len - 1);
                  S_Ver, B_Ver : Boolean;
               begin
                  Fill_Rand (Hash);
                  Fill_Rand (Salt);
                  Fill_Rand (Byte_Seq (Blind));

                  --  1) SPARK Sign_PSS (CRT) -> BoringSSL verify + SPARK verify
                  Sign_PSS (Hash, H_Len, PSS_Alg, N_Buf, Mod_Len, D_Buf, Salt,
                            S_Sig, S_SigLen, S_OK, Blind, Pub_Exp => 65537, CRT => CRT);
                  Signed := Signed + 1;
                  if not S_OK or else S_SigLen /= Mod_Len then
                     Fail ("RSA_SIGN_PSS", "SPARK Sign_PSS failed bits=" & Bits'Image);
                  else
                     B_Ver := Bssl_RSA_Verify_PSS
                       (Hash (0)'Address, size_t (H_Len), int (Alg_Id),
                        N_Buf (0)'Address, size_t (Mod_Len), 65537,
                        S_Sig (0)'Address, size_t (S_SigLen)) = 1;
                     S_Ver := Verify_PSS (Hash, H_Len, PSS_Alg, N_Buf, Mod_Len, 65537, S_Sig, S_SigLen);
                     Evals := Evals + 1;
                     if not B_Ver or not S_Ver then
                        Fail ("RSA_PSS_ROUNDTRIP", "B=" & B_Ver'Image & " S=" & S_Ver'Image);
                     end if;

                     --  Mutate PSS signature and check both agree
                     for M_Round in 1 .. 4 loop
                        Mut_Sig := S_Sig;
                        if M_Round = 1 then
                           Mutate_Bytes (Mut_Sig);
                        elsif M_Round = 2 then
                           --  Set sig = N (must reject: s >= n)
                           Mut_Sig := N_Buf;
                        elsif M_Round = 3 then
                           --  Set sig = N - 1
                           Mut_Sig := N_Buf;
                           Mut_Sig (Mod_Len - 1) := Byte (Unsigned_8 (Mut_Sig (Mod_Len - 1)) xor 1);
                        else
                           --  Wrong hash bit flip
                           Hash (0) := Byte (Unsigned_8 (Hash (0)) xor 1);
                        end if;
                        B_Ver := Bssl_RSA_Verify_PSS
                          (Hash (0)'Address, size_t (H_Len), int (Alg_Id),
                           N_Buf (0)'Address, size_t (Mod_Len), 65537,
                           Mut_Sig (0)'Address, size_t (Mod_Len)) = 1;
                        S_Ver := Verify_PSS (Hash, H_Len, PSS_Alg, N_Buf, Mod_Len, 65537, Mut_Sig, Mod_Len);
                        Evals := Evals + 1;
                        if B_Ver /= S_Ver then
                           Fail ("RSA_PSS_MUT", "B=" & B_Ver'Image & " S=" & S_Ver'Image & " r=" & M_Round'Image);
                        end if;
                        if M_Round = 4 then
                           Hash (0) := Byte (Unsigned_8 (Hash (0)) xor 1);
                        end if;
                     end loop;
                  end if;

                  --  2) BoringSSL Sign_PSS -> SPARK Verify_PSS
                  B_OK := Bssl_RSA_Sign_PSS
                    (Hash (0)'Address, size_t (H_Len), int (Alg_Id),
                     N_Buf (0)'Address, size_t (Mod_Len), 65537,
                     D_Buf (0)'Address, P_Buf (0)'Address, Q_Buf (0)'Address,
                     DP_Buf (0)'Address, DQ_Buf (0)'Address, QI_Buf (0)'Address,
                     B_Sig (0)'Address, B_SigLen'Access);
                  if B_OK = 1 and then N32 (B_SigLen) = Mod_Len then
                     S_Ver := Verify_PSS (Hash, H_Len, PSS_Alg, N_Buf, Mod_Len, 65537, B_Sig, Mod_Len);
                     Evals := Evals + 1;
                     if not S_Ver then
                        Fail ("RSA_BSSL_PSS_SIGN_SPARK_REJ", "bits=" & Bits'Image & " alg=" & Alg_Id'Image);
                     end if;
                  end if;

                  --  3) PKCS#1 v1.5 deterministic: SPARK Sign == BoringSSL Sign byte-for-byte!
                  Sign_PKCS1_v1_5 (Hash, H_Len, N_Buf, Mod_Len, D_Buf,
                                   S_Sig, S_SigLen, S_OK, Blind, Pub_Exp => 65537, CRT => CRT);
                  B_OK := Bssl_RSA_Sign_PKCS1
                    (Hash (0)'Address, size_t (H_Len), int (Alg_Id),
                     N_Buf (0)'Address, size_t (Mod_Len), 65537,
                     D_Buf (0)'Address, P_Buf (0)'Address, Q_Buf (0)'Address,
                     DP_Buf (0)'Address, DQ_Buf (0)'Address, QI_Buf (0)'Address,
                     B_Sig (0)'Address, B_SigLen'Access);
                  Signed := Signed + 1;
                  if not S_OK or else B_OK /= 1 or else N32 (B_SigLen) /= Mod_Len
                    or else S_Sig /= B_Sig
                  then
                     Fail ("RSA_PKCS1_SIGN_DIFF", "bits=" & Bits'Image & " alg=" & Alg_Id'Image);
                  else
                     B_Ver := Bssl_RSA_Verify_PKCS1
                       (Hash (0)'Address, size_t (H_Len), int (Alg_Id),
                        N_Buf (0)'Address, size_t (Mod_Len), 65537,
                        S_Sig (0)'Address, size_t (Mod_Len)) = 1;
                     S_Ver := Verify_PKCS1_v1_5 (Hash, H_Len, N_Buf, Mod_Len, 65537, S_Sig, Mod_Len);
                     Evals := Evals + 1;
                     if not B_Ver or not S_Ver then
                        Fail ("RSA_PKCS1_ROUNDTRIP", "B=" & B_Ver'Image & " S=" & S_Ver'Image);
                     end if;
                     --  Mutate PKCS#1 sig
                     Mut_Sig := S_Sig;
                     Mutate_Bytes (Mut_Sig);
                     B_Ver := Bssl_RSA_Verify_PKCS1
                       (Hash (0)'Address, size_t (H_Len), int (Alg_Id),
                        N_Buf (0)'Address, size_t (Mod_Len), 65537,
                        Mut_Sig (0)'Address, size_t (Mod_Len)) = 1;
                     S_Ver := Verify_PKCS1_v1_5 (Hash, H_Len, N_Buf, Mod_Len, 65537, Mut_Sig, Mod_Len);
                     Evals := Evals + 1;
                     if B_Ver /= S_Ver then
                        Fail ("RSA_PKCS1_MUT", "B=" & B_Ver'Image & " S=" & S_Ver'Image);
                     end if;
                  end if;
               end;
            end loop;

            --  Crafted near-valid malformed PKCS#1 v1.5 and PSS EM blocks
            --  signed with EM^d mod n so both verifiers execute every single
            --  padding/DigestInfo/MGF1/salt-length check directly!
            declare
               --  SHA-256 DigestInfo prefix (19 bytes)
               DI_SHA256 : constant Byte_Seq (0 .. 18) :=
                 (16#30#, 16#31#, 16#30#, 16#0D#,
                  16#06#, 16#09#, 16#60#, 16#86#, 16#48#, 16#01#, 16#65#, 16#03#, 16#04#, 16#02#, 16#01#,
                  16#05#, 16#00#, 16#04#, 16#20#);
               --  SHA-256 DigestInfo prefix with omitted NULL (17 bytes)
               DI_NoNull : constant Byte_Seq (0 .. 16) :=
                 (16#30#, 16#2F#, 16#30#, 16#0B#,
                  16#06#, 16#09#, 16#60#, 16#86#, 16#48#, 16#01#, 16#65#, 16#03#, 16#04#, 16#02#, 16#01#,
                  16#04#, 16#20#);
               H256    : Byte_Seq (0 .. 31);
               EM      : Byte_Seq (0 .. Mod_Len - 1);
               Raw_Sig : Byte_Seq (0 .. Mod_Len - 1);
               S_Ver, B_Ver : Boolean;

               procedure Check_PKCS1_EM (Label : String; E_Block : Byte_Seq) is
               begin
                  if Bssl_RSA_Raw_Priv
                       (E_Block (0)'Address, size_t (Mod_Len),
                        N_Buf (0)'Address, D_Buf (0)'Address, Raw_Sig (0)'Address) = 1
                  then
                     B_Ver := Bssl_RSA_Verify_PKCS1
                       (H256 (0)'Address, 32, 0, N_Buf (0)'Address, size_t (Mod_Len), 65537,
                        Raw_Sig (0)'Address, size_t (Mod_Len)) = 1;
                     S_Ver := Verify_PKCS1_v1_5
                       (H256, 32, N_Buf, Mod_Len, 65537, Raw_Sig, Mod_Len);
                     Evals := Evals + 1;
                     if B_Ver /= S_Ver then
                        Fail ("RSA_FORGED_PKCS1_" & Label,
                              "B=" & B_Ver'Image & " S=" & S_Ver'Image & " bits=" & Bits'Image);
                     end if;
                  end if;
               end Check_PKCS1_EM;

               procedure Check_PSS_EM (Label : String; E_Block : Byte_Seq) is
               begin
                  if Bssl_RSA_Raw_Priv
                       (E_Block (0)'Address, size_t (Mod_Len),
                        N_Buf (0)'Address, D_Buf (0)'Address, Raw_Sig (0)'Address) = 1
                  then
                     B_Ver := Bssl_RSA_Verify_PSS
                       (H256 (0)'Address, 32, 0, N_Buf (0)'Address, size_t (Mod_Len), 65537,
                        Raw_Sig (0)'Address, size_t (Mod_Len)) = 1;
                     S_Ver := Verify_PSS
                       (H256, 32, PSS_SHA256, N_Buf, Mod_Len, 65537, Raw_Sig, Mod_Len);
                     Evals := Evals + 1;
                     if B_Ver /= S_Ver then
                        Fail ("RSA_FORGED_PSS_" & Label,
                              "B=" & B_Ver'Image & " S=" & S_Ver'Image & " bits=" & Bits'Image);
                     end if;
                  end if;
               end Check_PSS_EM;

               procedure Build_Valid_PKCS1 (Out_EM : out Byte_Seq) is
                  T_Len : constant N32 := 19 + 32;
                  PS_End : constant N32 := Mod_Len - T_Len - 2;
               begin
                  Out_EM := (others => 16#FF#);
                  Out_EM (0) := 16#00#;
                  Out_EM (1) := 16#01#;
                  Out_EM (PS_End + 1) := 16#00#;
                  Out_EM (PS_End + 2 .. PS_End + 20) := DI_SHA256;
                  Out_EM (PS_End + 21 .. Mod_Len - 1) := H256;
               end Build_Valid_PKCS1;

               --  Build a PSS EM block with arbitrary salt_len, trailer, top_mask, or PS corruption
               procedure Build_Custom_PSS
                 (Out_EM   : out Byte_Seq;
                  Salt_Len : N32;
                  Trailer  : Byte := 16#BC#;
                  Sep_Byte : Byte := 16#01#;
                  Top_Bit  : Boolean := False;
                  Bad_PS   : Boolean := False)
               is
                  H_Len    : constant N32 := 32;
                  DB_Len   : constant N32 := Mod_Len - H_Len - 1;
                  Salt     : Byte_Seq (0 .. N32'Max (1, Salt_Len) - 1) := (others => 16#42#);
                  M_Prime  : Byte_Seq (0 .. 8 + H_Len + Salt_Len - 1) := (others => 0);
                  H_Dig    : SPARKTLSCrypto.Hashing.SHA256.Digest;
                  DB       : Byte_Seq (0 .. DB_Len - 1) := (others => 0);
                  Mask     : Byte_Seq (0 .. DB_Len - 1) := (others => 0);
                  Ctr      : Unsigned_32 := 0;
                  Pos      : N32 := 0;
                  Seed     : Byte_Seq (0 .. H_Len + 3);
                  Blk      : SPARKTLSCrypto.Hashing.SHA256.Digest;
               begin
                  M_Prime (8 .. 8 + H_Len - 1) := H256;
                  if Salt_Len > 0 then
                     M_Prime (8 + H_Len .. 8 + H_Len + Salt_Len - 1) := Salt (0 .. Salt_Len - 1);
                  end if;
                  SPARKTLSCrypto.Hashing.SHA256.Hash (H_Dig, M_Prime);

                  DB (DB_Len - Salt_Len - 1) := Sep_Byte;
                  if Bad_PS then
                     DB (0) := 16#01#;
                  end if;
                  if Salt_Len > 0 then
                     DB (DB_Len - Salt_Len .. DB_Len - 1) := Salt (0 .. Salt_Len - 1);
                  end if;

                  --  MGF1-SHA256(H_Dig, DB_Len)
                  Seed (0 .. H_Len - 1) := Byte_Seq (H_Dig);
                  while Pos < DB_Len loop
                     Seed (H_Len)     := Byte (Shift_Right (Ctr, 24) and 16#FF#);
                     Seed (H_Len + 1) := Byte (Shift_Right (Ctr, 16) and 16#FF#);
                     Seed (H_Len + 2) := Byte (Shift_Right (Ctr, 8) and 16#FF#);
                     Seed (H_Len + 3) := Byte (Ctr and 16#FF#);
                     SPARKTLSCrypto.Hashing.SHA256.Hash (Blk, Seed);
                     for I in N32 range 0 .. H_Len - 1 loop
                        exit when Pos + I >= DB_Len;
                        Mask (Pos + I) := Blk (I);
                     end loop;
                     Pos := Pos + H_Len;
                     Ctr := Ctr + 1;
                  end loop;

                  for I in DB'Range loop
                     Out_EM (I) := Byte (Unsigned_8 (DB (I)) xor Unsigned_8 (Mask (I)));
                  end loop;
                  --  Clear or deliberately set MSB (modBits - 1 = 2047 => top 1 bit must be 0)
                  if Top_Bit then
                     Out_EM (0) := Byte (Unsigned_8 (Out_EM (0)) or 16#80#);
                  else
                     Out_EM (0) := Byte (Unsigned_8 (Out_EM (0)) and 16#7F#);
                  end if;
                  Out_EM (DB_Len .. DB_Len + H_Len - 1) := Byte_Seq (H_Dig);
                  Out_EM (Mod_Len - 1) := Trailer;
               end Build_Custom_PSS;
            begin
               Fill_Rand (H256);

               --  PKCS#1 v1.5 baseline valid + 10 targeted forgeries
               Build_Valid_PKCS1 (EM);
               Check_PKCS1_EM ("CONTROL_VALID", EM);
               EM (0) := 16#01#; Check_PKCS1_EM ("BAD_B0", EM);
               Build_Valid_PKCS1 (EM); EM (1) := 16#02#; Check_PKCS1_EM ("BAD_B1_02", EM);
               Build_Valid_PKCS1 (EM); EM (2) := 16#FE#; Check_PKCS1_EM ("BAD_PS_START", EM);
               Build_Valid_PKCS1 (EM); EM (10) := 16#00#; Check_PKCS1_EM ("EARLY_00_SEP", EM);
               Build_Valid_PKCS1 (EM); EM (Mod_Len - 52) := 16#01#; Check_PKCS1_EM ("NO_00_SEP", EM);
               --  Bleichenbacher trailing garbage byte after DigestInfo
               EM := (others => 16#FF#);
               EM (0) := 16#00#; EM (1) := 16#01#;
               EM (Mod_Len - 53) := 16#00#;
               EM (Mod_Len - 52 .. Mod_Len - 34) := DI_SHA256;
               EM (Mod_Len - 33 .. Mod_Len - 2) := H256;
               EM (Mod_Len - 1) := 16#00#;
               Check_PKCS1_EM ("BLEICHENBACHER_TRAIL", EM);
               --  Omitted NULL in DigestInfo
               EM := (others => 16#FF#);
               EM (0) := 16#00#; EM (1) := 16#01#;
               EM (Mod_Len - 50) := 16#00#;
               EM (Mod_Len - 49 .. Mod_Len - 33) := DI_NoNull;
               EM (Mod_Len - 32 .. Mod_Len - 1) := H256;
               Check_PKCS1_EM ("OMITTED_NULL", EM);

               --  RSA-PSS baseline valid + 8 targeted forgeries
               Build_Custom_PSS (EM, Salt_Len => 32);
               Check_PSS_EM ("CONTROL_VALID", EM);
               Build_Custom_PSS (EM, Salt_Len => 32, Trailer => 16#BD#);
               Check_PSS_EM ("BAD_TRAILER", EM);
               Build_Custom_PSS (EM, Salt_Len => 32, Top_Bit => True);
               Check_PSS_EM ("NONZERO_TOPBIT", EM);
               Build_Custom_PSS (EM, Salt_Len => 32, Sep_Byte => 16#02#);
               Check_PSS_EM ("BAD_SEP", EM);
               Build_Custom_PSS (EM, Salt_Len => 32, Bad_PS => True);
               Check_PSS_EM ("NONZERO_PS", EM);
               Build_Custom_PSS (EM, Salt_Len => 0);
               Check_PSS_EM ("SALT_0", EM);
               Build_Custom_PSS (EM, Salt_Len => 31);
               Check_PSS_EM ("SALT_31", EM);
               Build_Custom_PSS (EM, Salt_Len => 33);
               Check_PSS_EM ("SALT_33", EM);
            end;
         end;
      end loop;
      Put_Line ("[rsa] Evaluated" & Evals'Image & " verify checks," & Signed'Image & " signatures.");
   end Fuzz_RSA;

   ---------------------------------------------------------------------------
   --  Mode 2: ECDSA (P-256 & P-384 sign/verify + boundary & adversarial cases)
   ---------------------------------------------------------------------------

   procedure Fuzz_ECDSA (Iters : Natural) is
      P256_N : constant Byte_Seq (0 .. 31) := SPARKTLSCrypto.P256.Point.P256_N;
      P384_N : constant Byte_Seq (0 .. 47) :=
        (16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#,
         16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#,
         16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#,
         16#C7#, 16#63#, 16#4D#, 16#81#, 16#F4#, 16#37#, 16#2D#, 16#DF#,
         16#58#, 16#1A#, 16#0D#, 16#B2#, 16#48#, 16#B0#, 16#A7#, 16#7A#,
         16#EC#, 16#EC#, 16#19#, 16#6A#, 16#CC#, 16#C5#, 16#29#, 16#73#);
      Evals : Natural := 0;
   begin
      --  P-256
      for It in 1 .. Iters loop
         declare
            D_Raw  : Byte_Seq (0 .. 31);
            H_Raw  : Bytes_32;
            K_Val  : Bytes_32;
            K_OK   : Boolean;
            Blind  : Byte_Seq (0 .. 39);
            Pt     : SPARKTLSCrypto.P256.Point.P256_Jacobian;
            PK     : Byte_Seq (0 .. 64);
            Qx, Qy : SPARKTLSCrypto.P256.ECDSA.ECDSA_Sig_Half;
            R, S   : SPARKTLSCrypto.P256.ECDSA.ECDSA_Sig_Half;
            BR, BS : Byte_Seq (0 .. 31);
            S_OK   : Boolean;
            S_Ver, B_Ver : Boolean;
         begin
            Fill_Rand (D_Raw);
            D_Raw (0) := Byte (Unsigned_8 (D_Raw (0)) and 16#7F#);
            D_Raw (31) := Byte (Unsigned_8 (D_Raw (31)) or 16#01#);
            Fill_Rand (Blind);

            --  Mix random hashes with critical edge cases (0, n, n-1, n+1, FF..FF)
            case It mod 10 is
               when 0 => H_Raw := (others => 0);
               when 1 => H_Raw := Bytes_32 (P256_N);
               when 2 => H_Raw := Bytes_32 (P256_N); H_Raw (31) := Byte (Unsigned_8 (H_Raw (31)) - 1);
               when 3 => H_Raw := Bytes_32 (P256_N); H_Raw (31) := Byte (Unsigned_8 (H_Raw (31)) + 1);
               when 4 => H_Raw := (others => 16#FF#);
               when others => Fill_Rand (Byte_Seq (H_Raw));
            end case;

            SPARKTLSCrypto.P256.Point.P256_Mulgen (Pt, D_Raw, 32);
            SPARKTLSCrypto.P256.Point.P256_To_Affine (Pt);
            SPARKTLSCrypto.P256.Point.P256_Encode (PK, Pt);
            Qx := PK (1 .. 32);
            Qy := PK (33 .. 64);

            --  SPARK RFC 6979 + Sign -> BoringSSL Verify + SPARK Verify
            SPARKTLSCrypto.RFC6979.Derive_K_P256 (Bytes_32 (D_Raw), H_Raw, K_Val, K_OK);
            if K_OK then
               SPARKTLSCrypto.P256.ECDSA.Sign
                 (H_Raw, D_Raw, Byte_Seq (K_Val), Blind, R, S, S_OK);
               if S_OK then
                  B_Ver := Bssl_ECDSA_Verify
                    (256, H_Raw (0)'Address, 32, Qx (0)'Address, Qy (0)'Address,
                     R (0)'Address, S (0)'Address) = 1;
                  S_Ver := SPARKTLSCrypto.P256.ECDSA.Verify (H_Raw, Qx, Qy, R, S);
                  Evals := Evals + 1;
                  if not B_Ver or not S_Ver then
                     Fail ("ECDSA_P256_SIGN", "B=" & B_Ver'Image & " S=" & S_Ver'Image & " H=" & Hex_Prefix (Byte_Seq (H_Raw)));
                  end if;

                  --  Adversarial mutations: R/S/Qx/Qy/Hash
                  declare
                     MR : Byte_Seq (0 .. 31) := R;
                     MS : Byte_Seq (0 .. 31) := S;
                     MQx : Byte_Seq (0 .. 31) := Qx;
                     MQy : Byte_Seq (0 .. 31) := Qy;
                     MH : Bytes_32 := H_Raw;
                  begin
                     case It mod 7 is
                        when 0 => MR := (others => 0);
                        when 1 => MS := (others => 0);
                        when 2 => MR := P256_N;
                        when 3 => MS := P256_N;
                        when 4 => Mutate_Bytes (MR);
                        when 5 => Mutate_Bytes (MQx);
                        when others => Mutate_Bytes (Byte_Seq (MH));
                     end case;
                     B_Ver := Bssl_ECDSA_Verify
                       (256, MH (0)'Address, 32, MQx (0)'Address, MQy (0)'Address,
                        MR (0)'Address, MS (0)'Address) = 1;
                     S_Ver := SPARKTLSCrypto.P256.ECDSA.Verify (MH, MQx, MQy, MR, MS);
                     Evals := Evals + 1;
                     if B_Ver /= S_Ver then
                        Fail ("ECDSA_P256_MUT", "B=" & B_Ver'Image & " S=" & S_Ver'Image & " case=" & Natural'Image (It mod 7));
                     end if;
                  end;
               end if;
            end if;

            --  BoringSSL Sign -> SPARK Verify
            if Bssl_ECDSA_Sign (256, H_Raw (0)'Address, 32, D_Raw (0)'Address, BR (0)'Address, BS (0)'Address) = 1 then
               S_Ver := SPARKTLSCrypto.P256.ECDSA.Verify (H_Raw, Qx, Qy, BR, BS);
               Evals := Evals + 1;
               if not S_Ver then
                  Fail ("ECDSA_P256_BSSL_SIGN", "SPARK rejected BoringSSL P-256 sig H=" & Hex_Prefix (Byte_Seq (H_Raw)));
               end if;
            end if;
         end;
      end loop;

      --  P-384
      for It in 1 .. Iters loop
         declare
            D_Raw  : Byte_Seq (0 .. 47);
            H_Raw  : Bytes_48;
            K_Val  : Bytes_48;
            K_OK   : Boolean;
            Blind  : Byte_Seq (0 .. 55);
            PK     : Byte_Seq (0 .. 96);
            Qx, Qy : Byte_Seq (0 .. 47);
            R, S   : Byte_Seq (0 .. 47);
            BR, BS : Byte_Seq (0 .. 47);
            S_OK   : Boolean;
            S_Ver, B_Ver : Boolean;
         begin
            Fill_Rand (D_Raw);
            D_Raw (0) := Byte (Unsigned_8 (D_Raw (0)) and 16#7F#);
            D_Raw (47) := Byte (Unsigned_8 (D_Raw (47)) or 16#01#);
            Fill_Rand (Blind);

            case It mod 10 is
               when 0 => H_Raw := (others => 0);
               when 1 => H_Raw := Bytes_48 (P384_N);
               when 2 => H_Raw := Bytes_48 (P384_N); H_Raw (47) := Byte (Unsigned_8 (H_Raw (47)) - 1);
               when 3 => H_Raw := Bytes_48 (P384_N); H_Raw (47) := Byte (Unsigned_8 (H_Raw (47)) + 1);
               when 4 => H_Raw := (others => 16#FF#);
               when others => Fill_Rand (Byte_Seq (H_Raw));
            end case;

            SPARKTLSCrypto.P384.Point.P384_Mulgen (PK, D_Raw);
            Qx := PK (1 .. 48);
            Qy := PK (49 .. 96);

            SPARKTLSCrypto.RFC6979.Derive_K_P384 (Bytes_48 (D_Raw), H_Raw, K_Val, K_OK);
            if K_OK then
               SPARKTLSCrypto.P384.ECDSA.Sign
                 (H_Raw, D_Raw, Byte_Seq (K_Val), Blind, R, S, S_OK);
               if S_OK then
                  B_Ver := Bssl_ECDSA_Verify
                    (384, H_Raw (0)'Address, 48, Qx (0)'Address, Qy (0)'Address,
                     R (0)'Address, S (0)'Address) = 1;
                  S_Ver := SPARKTLSCrypto.P384.ECDSA.Verify (H_Raw, Qx, Qy, R, S);
                  Evals := Evals + 1;
                  if not B_Ver or not S_Ver then
                     Fail ("ECDSA_P384_SIGN", "B=" & B_Ver'Image & " S=" & S_Ver'Image);
                  end if;

                  declare
                     MR  : Byte_Seq (0 .. 47) := R;
                     MS  : Byte_Seq (0 .. 47) := S;
                     MQx : Byte_Seq (0 .. 47) := Qx;
                     MQy : Byte_Seq (0 .. 47) := Qy;
                     MH  : Bytes_48 := H_Raw;
                  begin
                     case It mod 7 is
                        when 0 => MR := (others => 0);
                        when 1 => MS := (others => 0);
                        when 2 => MR := P384_N;
                        when 3 => MS := P384_N;
                        when 4 => Mutate_Bytes (MR);
                        when 5 => Mutate_Bytes (MQx);
                        when others => Mutate_Bytes (Byte_Seq (MH));
                     end case;
                     B_Ver := Bssl_ECDSA_Verify
                       (384, MH (0)'Address, 48, MQx (0)'Address, MQy (0)'Address,
                        MR (0)'Address, MS (0)'Address) = 1;
                     S_Ver := SPARKTLSCrypto.P384.ECDSA.Verify (MH, MQx, MQy, MR, MS);
                     Evals := Evals + 1;
                     if B_Ver /= S_Ver then
                        Fail ("ECDSA_P384_MUT", "B=" & B_Ver'Image & " S=" & S_Ver'Image & " case=" & Natural'Image (It mod 7));
                     end if;
                  end;
               end if;
            end if;

            if Bssl_ECDSA_Sign (384, H_Raw (0)'Address, 48, D_Raw (0)'Address, BR (0)'Address, BS (0)'Address) = 1 then
               S_Ver := SPARKTLSCrypto.P384.ECDSA.Verify (H_Raw, Qx, Qy, BR, BS);
               Evals := Evals + 1;
               if not S_Ver then
                  Fail ("ECDSA_P384_BSSL_SIGN", "SPARK rejected BoringSSL P-384 sig");
               end if;
            end if;
         end;
      end loop;
      Put_Line ("[ecdsa] Evaluated" & Evals'Image & " P-256 & P-384 verify checks.");
   end Fuzz_ECDSA;

   ---------------------------------------------------------------------------
   --  Mode 3: ECDHE (P-256, P-384, X25519)
   ---------------------------------------------------------------------------

   procedure Fuzz_ECDHE (Iters : Natural) is
      Evals : Natural := 0;
   begin
      --  P-256 ECDHE (valid + adversarial peer keys)
      for It in 1 .. Iters loop
         declare
            SK_A, SK_B : Byte_Seq (0 .. 31);
            Blind      : Byte_Seq (0 .. 39);
            Pt_B, Pt_W : SPARKTLSCrypto.P256.Point.P256_Jacobian;
            Pub_B      : Byte_Seq (0 .. 64);
            Out_Pt     : Byte_Seq (0 .. 64);
            B_SS       : Byte_Seq (0 .. 31);
            S_Valid    : U32;
            B_OK       : Boolean;
         begin
            Fill_Rand (SK_A);
            SK_A (0) := Byte (Unsigned_8 (SK_A (0)) and 16#7F#);
            SK_A (31) := Byte (Unsigned_8 (SK_A (31)) or 16#01#);
            Fill_Rand (SK_B);
            SK_B (0) := Byte (Unsigned_8 (SK_B (0)) and 16#7F#);
            SK_B (31) := Byte (Unsigned_8 (SK_B (31)) or 16#01#);
            Fill_Rand (Blind);

            SPARKTLSCrypto.P256.Point.P256_Mulgen (Pt_B, SK_B, 32);
            SPARKTLSCrypto.P256.Point.P256_To_Affine (Pt_B);
            SPARKTLSCrypto.P256.Point.P256_Encode (Pub_B, Pt_B);

            --  Valid peer point
            SPARKTLSCrypto.P256.Point.P256_Decode (Pt_W, Pub_B, S_Valid);
            B_OK := Bssl_ECDH (256, SK_A (0)'Address, Pub_B (0)'Address, 65, B_SS (0)'Address) = 1;
            Evals := Evals + 1;
            if S_Valid /= 1 or not B_OK then
               Fail ("ECDHE_P256_VALID", "S_Valid=" & S_Valid'Image & " B_OK=" & B_OK'Image);
            else
               SPARKTLSCrypto.P256.Point.P256_Mul_Blinded (Pt_W, Bytes_32 (SK_A), Blind);
               SPARKTLSCrypto.P256.Point.P256_To_Affine (Pt_W);
               SPARKTLSCrypto.P256.Point.P256_Encode (Out_Pt, Pt_W);
               if Out_Pt (1 .. 32) /= B_SS then
                  Fail ("ECDHE_P256_SS_DIFF", "S=" & Hex_Prefix (Out_Pt (1 .. 32)) & " B=" & Hex_Prefix (B_SS));
               end if;
            end if;

            --  Adversarial peer point mutations
            case It mod 5 is
               when 0 => Pub_B (0) := Byte (Rand_Mod (256)); if Pub_B (0) = 4 then Pub_B (0) := 2; end if;
               when 1 => Pub_B (1 .. 32) := (others => 16#FF#);
               when 2 => Pub_B (33 .. 64) := (others => 16#FF#);
               when 3 => Pub_B (1 .. 64) := (others => 0);
               when others => Mutate_Bytes (Pub_B (1 .. 64));
            end case;
            SPARKTLSCrypto.P256.Point.P256_Decode (Pt_W, Pub_B, S_Valid);
            B_OK := Bssl_ECDH (256, SK_A (0)'Address, Pub_B (0)'Address, 65, B_SS (0)'Address) = 1;
            Evals := Evals + 1;
            --  Note: BoringSSL EC_POINT_oct2point accepts compressed 0x02/0x03 only if len=33;
            --  for len=65 only 0x04 uncompressed is valid in both.
            if (S_Valid = 1) /= B_OK then
               Fail ("ECDHE_P256_MUT", "S_Valid=" & S_Valid'Image & " B_OK=" & B_OK'Image & " p0=" & Pub_B (0)'Image);
            end if;
         end;
      end loop;

      --  P-384 ECDHE
      for It in 1 .. Iters loop
         declare
            SK_A, SK_B : Byte_Seq (0 .. 47);
            Blind      : Byte_Seq (0 .. 55);
            Pub_B      : Byte_Seq (0 .. 96);
            S_SS       : Bytes_48;
            B_SS       : Byte_Seq (0 .. 47);
            S_OK, B_OK : Boolean;
         begin
            Fill_Rand (SK_A);
            SK_A (0) := Byte (Unsigned_8 (SK_A (0)) and 16#7F#);
            SK_A (47) := Byte (Unsigned_8 (SK_A (47)) or 16#01#);
            Fill_Rand (SK_B);
            SK_B (0) := Byte (Unsigned_8 (SK_B (0)) and 16#7F#);
            SK_B (47) := Byte (Unsigned_8 (SK_B (47)) or 16#01#);
            Fill_Rand (Blind);

            SPARKTLSCrypto.P384.Point.P384_Mulgen (Pub_B, SK_B);
            SPARKTLSCrypto.P384.Point.P384_ECDHE_Blinded (S_SS, S_OK, SK_A, Pub_B, Blind);
            B_OK := Bssl_ECDH (384, SK_A (0)'Address, Pub_B (0)'Address, 97, B_SS (0)'Address) = 1;
            Evals := Evals + 1;
            if (not S_OK) or (not B_OK) or (Byte_Seq (S_SS) /= B_SS) then
               Fail ("ECDHE_P384_VALID", "S_OK=" & S_OK'Image & " B_OK=" & B_OK'Image);
            end if;

            --  Adversarial P-384 peer point
            case It mod 5 is
               when 0 => Pub_B (0) := 16#05#;
               when 1 => Pub_B (1 .. 48) := (others => 16#FF#);
               when 2 => Pub_B (49 .. 96) := (others => 16#FF#);
               when 3 => Pub_B (1 .. 96) := (others => 0);
               when others => Mutate_Bytes (Pub_B (1 .. 96));
            end case;
            SPARKTLSCrypto.P384.Point.P384_ECDHE_Blinded (S_SS, S_OK, SK_A, Pub_B, Blind);
            B_OK := Bssl_ECDH (384, SK_A (0)'Address, Pub_B (0)'Address, 97, B_SS (0)'Address) = 1;
            Evals := Evals + 1;
            if S_OK /= B_OK then
               Fail ("ECDHE_P384_MUT", "S_OK=" & S_OK'Image & " B_OK=" & B_OK'Image);
            end if;
         end;
      end loop;

      --  X25519 (random + low-order + high-bit + non-canonical >= p)
      for It in 1 .. Iters * 5 loop
         declare
            SK, PK     : Bytes_32;
            S_Out, B_Out : Bytes_32;
            B_Nonzero  : int;
            S_All_Zero : Boolean;
         begin
            Fill_Rand (Byte_Seq (SK));
            case It mod 8 is
               when 0 => PK := (others => 0);
               when 1 => PK := (0 => 1, others => 0);
               when 2 => PK := (others => 16#FF#);
               when 3 => PK := (0 => 16#ED#, 31 => 16#7F#, others => 16#FF#);  --  p = 2^255 - 19
               when 4 => PK := (0 => 16#EE#, 31 => 16#FF#, others => 16#FF#);  --  p + 1 + high bit
               when others => Fill_Rand (Byte_Seq (PK));
            end case;
            SPARKTLSCrypto.X25519.Scalar_Mult (S_Out, SK, PK);
            B_Nonzero := Bssl_X25519 (B_Out (0)'Address, SK (0)'Address, PK (0)'Address);
            S_All_Zero := (for all B of S_Out => B = 0);
            Evals := Evals + 1;
            if S_Out /= B_Out or else (not S_All_Zero) /= (B_Nonzero = 1) then
               Fail ("X25519_DIFF", "S=" & Hex_Prefix (Byte_Seq (S_Out)) & " B=" & Hex_Prefix (Byte_Seq (B_Out)));
            end if;
         end;
      end loop;
      Put_Line ("[ecdhe] Evaluated" & Evals'Image & " P-256, P-384, and X25519 checks.");
   end Fuzz_ECDHE;

   ---------------------------------------------------------------------------
   --  Mode 4: Ed25519 (deterministic sign + verify + edge cases)
   ---------------------------------------------------------------------------

   procedure Fuzz_Ed25519 (Iters : Natural) is
      --  Order L (little-endian)
      Ed_L : constant Bytes_32 :=
        (16#ED#, 16#D3#, 16#F5#, 16#5C#, 16#1A#, 16#63#, 16#12#, 16#58#,
         16#D6#, 16#9C#, 16#F7#, 16#A2#, 16#DE#, 16#F9#, 16#DE#, 16#14#,
         16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
         16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#10#);
      Evals : Natural := 0;
   begin
      for It in 1 .. Iters loop
         declare
            Seed        : Bytes_32;
            S_PK, B_PK  : Bytes_32;
            S_SK, B_SK  : Bytes_64;
            M_Len       : constant N32 :=
              (case It mod 6 is
                  when 0 => 0,
                  when 1 => 1,
                  when 2 => 64,
                  when 3 => 127,
                  when 4 => 128,
                  when others => N32 (Rand_Mod (512)));
            Msg         : Byte_Seq (0 .. M_Len - 1);
            S_SM        : Byte_Seq (0 .. M_Len + 63);
            B_Sig       : Bytes_64;
            Open_M      : Byte_Seq (0 .. M_Len + 63);
            S_Valid     : Boolean;
            Open_Len    : I32;
            B_Valid     : Boolean;
         begin
            Fill_Rand (Byte_Seq (Seed));
            if M_Len > 0 then Fill_Rand (Msg); end if;

            SPARKTLSCrypto.Ed25519.Keypair (Seed, S_PK, S_SK);
            Bssl_Ed25519_Keypair (Seed (0)'Address, B_PK (0)'Address, B_SK (0)'Address);
            if S_PK /= B_PK or else S_SK /= B_SK then
               Fail ("ED25519_KEYPAIR", "S_PK=" & Hex_Prefix (Byte_Seq (S_PK)));
            end if;

            SPARKTLSCrypto.Ed25519.Sign (S_SM, Msg, S_SK);
            if Bssl_Ed25519_Sign (B_Sig (0)'Address, Addr_Or_Null (Msg), size_t (M_Len), B_SK (0)'Address) /= 1 then
               Fail ("ED25519_BSSL_SIGN", "BoringSSL sign failed");
            elsif S_SM (0 .. 63) /= Byte_Seq (B_Sig) then
               Fail ("ED25519_SIGN_DIFF", "S=" & Hex_Prefix (S_SM (0 .. 63)) & " B=" & Hex_Prefix (Byte_Seq (B_Sig)));
            end if;

            --  Verify valid
            SPARKTLSCrypto.Ed25519.Open (Open_M, S_Valid, Open_Len, S_SM, S_PK);
            B_Valid := Bssl_Ed25519_Verify (Addr_Or_Null (Msg), size_t (M_Len), B_Sig (0)'Address, B_PK (0)'Address) = 1;
            Evals := Evals + 1;
            if not S_Valid or not B_Valid or Open_Len /= I32 (M_Len) then
               Fail ("ED25519_VERIFY_VALID", "S=" & S_Valid'Image & " B=" & B_Valid'Image);
            end if;

            --  Mutate signature / PK (malleability S >= L, non-canonical R, bad PK, bit flips)
            declare
               M_SM : Byte_Seq (0 .. M_Len + 63) := S_SM;
               M_PK : Bytes_32 := S_PK;
            begin
               case It mod 7 is
                  when 0 => M_SM (32 .. 63) := Byte_Seq (Ed_L);  --  S = L
                  when 1 =>
                     --  S = S + L (if it fits, else S = L + 1)
                     M_SM (32 .. 63) := Byte_Seq (Ed_L);
                     M_SM (32) := Byte (Unsigned_8 (M_SM (32)) + 1);
                  when 2 =>
                     --  Non-canonical R: y = p = 2^255 - 19
                     M_SM (0 .. 31) := (0 => 16#ED#, 31 => 16#7F#, others => 16#FF#);
                  when 3 =>
                     --  x = 0 with sign bit set in R (01 00..00 80)
                     M_SM (0 .. 31) := (0 => 1, 31 => 16#80#, others => 0);
                  when 4 =>
                     --  Non-canonical PK: y = p
                     M_PK := (0 => 16#ED#, 31 => 16#7F#, others => 16#FF#);
                  when 5 =>
                     --  Small-order identity PK (01 00..00) with R = identity, S = 0
                     M_PK := (0 => 1, others => 0);
                     M_SM (0 .. 31) := (0 => 1, others => 0);
                     M_SM (32 .. 63) := (others => 0);
                  when others =>
                     Mutate_Bytes (M_SM (0 .. 63));
               end case;
               SPARKTLSCrypto.Ed25519.Open (Open_M, S_Valid, Open_Len, M_SM, M_PK);
               B_Valid := Bssl_Ed25519_Verify
                 (Addr_Or_Null (Msg), size_t (M_Len), M_SM (0)'Address, M_PK (0)'Address) = 1;
               Evals := Evals + 1;
               if S_Valid /= B_Valid then
                  Fail ("ED25519_MUT", "case=" & Natural'Image (It mod 7)
                        & " S=" & S_Valid'Image & " B=" & B_Valid'Image);
               end if;
            end;
         end;
      end loop;
      --  All 8 Ed25519 small-order torsion points (order 1, 2, 4, 8) as PK and R
      declare
         type Torsion_List is array (0 .. 7) of Bytes_32;
         Torsion : constant Torsion_List :=
           (0 => (0 => 16#01#, others => 0),  --  (0, 1) order 1
            1 => (0 => 16#EC#, 31 => 16#7F#, others => 16#FF#),  --  (0, -1) order 2
            2 => (16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
                  16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
                  16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
                  16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#),  --  order 4 (sign=0)
            3 => (31 => 16#80#, others => 0),  --  order 4 (sign=1)
            4 => (16#C7#, 16#17#, 16#6A#, 16#70#, 16#3D#, 16#4D#, 16#D8#, 16#4F#,
                  16#BA#, 16#3C#, 16#0B#, 16#76#, 16#0D#, 16#10#, 16#67#, 16#0F#,
                  16#2A#, 16#20#, 16#53#, 16#FA#, 16#2C#, 16#39#, 16#CC#, 16#C6#,
                  16#4E#, 16#C7#, 16#FD#, 16#77#, 16#92#, 16#AC#, 16#03#, 16#7A#),  --  order 8
            5 => (16#C7#, 16#17#, 16#6A#, 16#70#, 16#3D#, 16#4D#, 16#D8#, 16#4F#,
                  16#BA#, 16#3C#, 16#0B#, 16#76#, 16#0D#, 16#10#, 16#67#, 16#0F#,
                  16#2A#, 16#20#, 16#53#, 16#FA#, 16#2C#, 16#39#, 16#CC#, 16#C6#,
                  16#4E#, 16#C7#, 16#FD#, 16#77#, 16#92#, 16#AC#, 16#03#, 16#FA#),  --  order 8
            6 => (16#26#, 16#E8#, 16#95#, 16#8F#, 16#C2#, 16#B2#, 16#27#, 16#B0#,
                  16#45#, 16#C3#, 16#F4#, 16#89#, 16#F2#, 16#EF#, 16#98#, 16#F0#,
                  16#D5#, 16#DF#, 16#AC#, 16#05#, 16#D3#, 16#C6#, 16#33#, 16#39#,
                  16#B1#, 16#38#, 16#02#, 16#88#, 16#6D#, 16#53#, 16#FC#, 16#05#),  --  order 8
            7 => (16#26#, 16#E8#, 16#95#, 16#8F#, 16#C2#, 16#B2#, 16#27#, 16#B0#,
                  16#45#, 16#C3#, 16#F4#, 16#89#, 16#F2#, 16#EF#, 16#98#, 16#F0#,
                  16#D5#, 16#DF#, 16#AC#, 16#05#, 16#D3#, 16#C6#, 16#33#, 16#39#,
                  16#B1#, 16#38#, 16#02#, 16#88#, 16#6D#, 16#53#, 16#FC#, 16#85#)); --  order 8
         Msg4     : constant Byte_Seq (0 .. 3) := (16#74#, 16#65#, 16#73#, 16#74#);
         SM_T     : Byte_Seq (0 .. 67) := (others => 0);
         Open_T   : Byte_Seq (0 .. 67);
         S_V, B_V : Boolean;
         O_Len    : I32;
      begin
         SM_T (64 .. 67) := Msg4;
         for P_Idx in Torsion'Range loop
            for R_Idx in Torsion'Range loop
               SM_T (0 .. 31) := Byte_Seq (Torsion (R_Idx));
               SM_T (32 .. 63) := (others => 0);
               SPARKTLSCrypto.Ed25519.Open (Open_T, S_V, O_Len, SM_T, Torsion (P_Idx));
               B_V := Bssl_Ed25519_Verify
                 (Msg4 (0)'Address, 4, SM_T (0)'Address, Torsion (P_Idx) (0)'Address) = 1;
               Evals := Evals + 1;
               if S_V /= B_V then
                  Fail ("ED25519_TORSION",
                        "PK=" & P_Idx'Image & " R=" & R_Idx'Image
                        & " S=" & S_V'Image & " B=" & B_V'Image);
               end if;
            end loop;
         end loop;
      end;
      Put_Line ("[ed25519] Evaluated" & Evals'Image & " Ed25519 checks.");
   end Fuzz_Ed25519;

   ---------------------------------------------------------------------------
   --  Mode 5: AEAD (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305)
   ---------------------------------------------------------------------------

   procedure Fuzz_AEAD (Iters : Natural) is
      Lens : constant array (0 .. 18) of N32 :=
        (0, 1, 15, 16, 17, 31, 32, 63, 64, 65, 127, 128, 255, 256, 512, 1023, 1024, 1025, 2063);
      Evals : Natural := 0;
   begin
      for It in 1 .. Iters loop
         declare
            PT_Len  : constant N32 :=
              (if It <= Lens'Length then Lens (It - 1)
               elsif It mod 3 = 0 then Lens (Rand_Mod (Lens'Length))
               else N32 (Rand_Mod (2500)));
            AAD_Len : constant N32 :=
              (if It mod 4 = 0 then 0
               elsif It mod 4 = 1 then 13
               else N32 (Rand_Mod (128)));
            PT      : Byte_Seq (0 .. PT_Len - 1);
            AAD     : Byte_Seq (0 .. AAD_Len - 1);
            Nonce   : Bytes_12;
            K16_Raw : Bytes_16;
            K32_Raw : Bytes_32;
            K128    : SPARKNaCl.AES.AES128_Key;
            K256    : SPARKNaCl.AES.AES256_Key;
            CK      : SPARKNaCl.Core.ChaCha20_Key;
            S_CT    : Byte_Seq (0 .. PT_Len - 1);
            B_CT    : Byte_Seq (0 .. PT_Len - 1);
            S_Tag, B_Tag : Bytes_16;
            Dec     : Byte_Seq (0 .. PT_Len - 1);
            S_OK    : Boolean;
            B_OK    : Boolean;
         begin
            if PT_Len > 0 then Fill_Rand (PT); end if;
            if AAD_Len > 0 then Fill_Rand (AAD); end if;
            Fill_Rand (Byte_Seq (Nonce));
            Fill_Rand (Byte_Seq (K16_Raw));
            Fill_Rand (Byte_Seq (K32_Raw));
            SPARKNaCl.AES.Construct (K128, K16_Raw);
            SPARKNaCl.AES.Construct (K256, K32_Raw);
            SPARKNaCl.Core.Construct (CK, K32_Raw);

            --  1) AES-128-GCM (one-shot + prepared + tamper decrypt)
            if Bssl_AEAD_Seal (0, K16_Raw (0)'Address, 16, Nonce (0)'Address, 12,
                               Addr_Or_Null (AAD), size_t (AAD_Len),
                               Addr_Or_Null (PT), size_t (PT_Len),
                               Addr_Or_Null (B_CT), B_Tag (0)'Address) /= 1
            then
               Fail ("AES128_BSSL_SEAL", "BoringSSL seal failed");
            else
               SPARKTLSCrypto.AES_GCM.Encrypt (S_CT, S_Tag, PT, Nonce, K128, AAD);
               Evals := Evals + 1;
               if S_CT /= B_CT or else S_Tag /= B_Tag then
                  Fail ("AES128_SEAL_DIFF", "pt=" & PT_Len'Image & " aad=" & AAD_Len'Image);
               end if;

               --  Prepared encrypt & decrypt
               if PT_Len > 0 then
                  declare
                     Ctx : SPARKTLSCrypto.AES_GCM.Prepared_Key;
                     Buf : Byte_Seq (0 .. PT_Len - 1) := PT;
                     PTag : Bytes_16;
                  begin
                     SPARKTLSCrypto.AES_GCM.Prepare_128 (Ctx, K128);
                     SPARKTLSCrypto.AES_GCM.Encrypt_Prepared (Buf, PTag, Nonce, Ctx, AAD);
                     Evals := Evals + 1;
                     if Buf /= B_CT or else PTag /= B_Tag then
                        Fail ("AES128_PREP_SEAL_DIFF", "pt=" & PT_Len'Image);
                     end if;
                     SPARKTLSCrypto.AES_GCM.Decrypt_Prepared (Buf, S_OK, PTag, Nonce, Ctx, AAD);
                     Evals := Evals + 1;
                     if not S_OK or else Buf /= PT then
                        Fail ("AES128_PREP_OPEN_VALID", "pt=" & PT_Len'Image);
                     end if;
                     --  Flip 1 bit in tag -> must reject AND zero Buf!
                     Buf := B_CT;
                     PTag (N32 (Rand_Mod (16))) := Byte (Unsigned_8 (PTag (N32 (Rand_Mod (16)))) xor 1);
                     --  Ensure tag actually changed
                     PTag (0) := Byte (Unsigned_8 (PTag (0)) xor 16#80#);
                     SPARKTLSCrypto.AES_GCM.Decrypt_Prepared (Buf, S_OK, PTag, Nonce, Ctx, AAD);
                     B_OK := Bssl_AEAD_Open (0, K16_Raw (0)'Address, 16, Nonce (0)'Address, 12,
                                             Addr_Or_Null (AAD), size_t (AAD_Len),
                                             Addr_Or_Null (B_CT), size_t (PT_Len),
                                             PTag (0)'Address, Addr_Or_Null (Dec)) = 1;
                     Evals := Evals + 1;
                     if S_OK /= B_OK or else (not S_OK and then (for some X of Buf => X /= 0)) then
                        Fail ("AES128_PREP_TAMPER", "S=" & S_OK'Image & " B=" & B_OK'Image);
                     end if;
                     SPARKTLSCrypto.AES_GCM.Clear (Ctx);
                  end;
               else
                  --  Empty ciphertext decrypt via Decrypt_InPlace
                  declare
                     Empty_Buf : Byte_Seq (0 .. -1);
                  begin
                     SPARKTLSCrypto.AES_GCM.Decrypt_InPlace (Empty_Buf, S_OK, S_Tag, Nonce, K128, AAD);
                     Evals := Evals + 1;
                     if not S_OK then
                        Fail ("AES128_EMPTY_OPEN", "aad=" & AAD_Len'Image);
                     end if;
                  end;
               end if;
            end if;

            --  2) AES-256-GCM
            if Bssl_AEAD_Seal (1, K32_Raw (0)'Address, 32, Nonce (0)'Address, 12,
                               Addr_Or_Null (AAD), size_t (AAD_Len),
                               Addr_Or_Null (PT), size_t (PT_Len),
                               Addr_Or_Null (B_CT), B_Tag (0)'Address) = 1
            then
               SPARKTLSCrypto.AES_GCM.Encrypt_256 (S_CT, S_Tag, PT, Nonce, K256, AAD);
               Evals := Evals + 1;
               if S_CT /= B_CT or else S_Tag /= B_Tag then
                  Fail ("AES256_SEAL_DIFF", "pt=" & PT_Len'Image & " aad=" & AAD_Len'Image);
               end if;
               if PT_Len > 0 then
                  declare
                     Ctx  : SPARKTLSCrypto.AES_GCM.Prepared_Key;
                     Buf  : Byte_Seq (0 .. PT_Len - 1) := PT;
                     PTag : Bytes_16;
                  begin
                     SPARKTLSCrypto.AES_GCM.Prepare_256 (Ctx, K256);
                     SPARKTLSCrypto.AES_GCM.Encrypt_Prepared (Buf, PTag, Nonce, Ctx, AAD);
                     Evals := Evals + 1;
                     if Buf /= B_CT or else PTag /= B_Tag then
                        Fail ("AES256_PREP_SEAL_DIFF", "pt=" & PT_Len'Image);
                     end if;
                     SPARKTLSCrypto.AES_GCM.Decrypt_Prepared (Buf, S_OK, PTag, Nonce, Ctx, AAD);
                     Evals := Evals + 1;
                     if not S_OK or else Buf /= PT then
                        Fail ("AES256_PREP_OPEN_VALID", "pt=" & PT_Len'Image);
                     end if;
                     SPARKTLSCrypto.AES_GCM.Clear (Ctx);
                  end;
               end if;
            end if;

            --  3) ChaCha20-Poly1305
            if Bssl_AEAD_Seal (2, K32_Raw (0)'Address, 32, Nonce (0)'Address, 12,
                               Addr_Or_Null (AAD), size_t (AAD_Len),
                               Addr_Or_Null (PT), size_t (PT_Len),
                               Addr_Or_Null (B_CT), B_Tag (0)'Address) = 1
            then
               SPARKTLSCrypto.ChaCha20_Poly1305.Encrypt
                 (S_CT, S_Tag, PT, SPARKNaCl.Core.ChaCha20_IETF_Nonce (Nonce), CK, AAD);
               Evals := Evals + 1;
               if S_CT /= B_CT or else S_Tag /= B_Tag then
                  Fail ("CHACHA_SEAL_DIFF", "pt=" & PT_Len'Image & " aad=" & AAD_Len'Image);
               end if;
            end if;
         end;
      end loop;
      Put_Line ("[aead] Evaluated" & Evals'Image & " AES-128-GCM, AES-256-GCM, and ChaCha20-Poly1305 checks.");
   end Fuzz_AEAD;

   ---------------------------------------------------------------------------
   --  Mode 6: SHA-1/256/384/512, HMAC, HKDF, Poly1305, Base64
   ---------------------------------------------------------------------------

   procedure Fuzz_Hash_KDF_MAC (Iters : Natural) is
      Lens : constant array (0 .. 15) of N32 :=
        (0, 1, 55, 56, 63, 64, 65, 111, 112, 119, 120, 127, 128, 129, 256, 1025);
      Evals : Natural := 0;
   begin
      for It in 1 .. Iters loop
         declare
            M_Len : constant N32 :=
              (if It <= Lens'Length then Lens (It - 1)
               elsif It mod 3 = 0 then Lens (Rand_Mod (Lens'Length))
               else N32 (Rand_Mod (600)));
            M     : Byte_Seq (0 .. M_Len - 1);
            Split : constant N32 := (if M_Len = 0 then 0 else N32 (Rand_Mod (Natural (M_Len) + 1)));
         begin
            if M_Len > 0 then Fill_Rand (M); end if;

            --  SHA-1
            declare
               S1 : SPARKTLSCrypto.Hashing.SHA1.Digest;
               B1 : Byte_Seq (0 .. 19);
            begin
               SPARKTLSCrypto.Hashing.SHA1.Hash (S1, M);
               Bssl_SHA1 (Addr_Or_Null (M), size_t (M_Len), B1 (0)'Address);
               Evals := Evals + 1;
               if Byte_Seq (S1) /= B1 then
                  Fail ("SHA1_DIFF", "len=" & M_Len'Image);
               end if;
            end;

            --  SHA-256 (one-shot + streaming split)
            declare
               S256, S256_St : SPARKTLSCrypto.Hashing.SHA256.Digest;
               B256          : Byte_Seq (0 .. 31);
               Ctx           : SPARKTLSCrypto.Hashing.SHA256.Context;
            begin
               SPARKTLSCrypto.Hashing.SHA256.Hash (S256, M);
               SPARKTLSCrypto.Hashing.SHA256.Init (Ctx);
               if Split > 0 then
                  SPARKTLSCrypto.Hashing.SHA256.Update (Ctx, M (0 .. Split - 1));
               end if;
               if Split < M_Len then
                  SPARKTLSCrypto.Hashing.SHA256.Update (Ctx, M (Split .. M_Len - 1));
               end if;
               SPARKTLSCrypto.Hashing.SHA256.Final (Ctx, S256_St);
               Bssl_SHA256 (Addr_Or_Null (M), size_t (M_Len), B256 (0)'Address);
               Evals := Evals + 2;
               if Byte_Seq (S256) /= B256 or else S256 /= S256_St then
                  Fail ("SHA256_DIFF", "len=" & M_Len'Image & " split=" & Split'Image);
               end if;
            end;

            --  SHA-384 (one-shot + streaming split)
            declare
               S384, S384_St : SPARKTLSCrypto.Hashing.SHA384.Digest;
               B384          : Byte_Seq (0 .. 47);
               Ctx           : SPARKTLSCrypto.Hashing.SHA384.Context;
            begin
               SPARKTLSCrypto.Hashing.SHA384.Hash (S384, M);
               SPARKTLSCrypto.Hashing.SHA384.Init (Ctx);
               if Split > 0 then
                  SPARKTLSCrypto.Hashing.SHA384.Update (Ctx, M (0 .. Split - 1));
               end if;
               if Split < M_Len then
                  SPARKTLSCrypto.Hashing.SHA384.Update (Ctx, M (Split .. M_Len - 1));
               end if;
               SPARKTLSCrypto.Hashing.SHA384.Final (Ctx, S384_St);
               Bssl_SHA384 (Addr_Or_Null (M), size_t (M_Len), B384 (0)'Address);
               Evals := Evals + 2;
               if Byte_Seq (S384) /= B384 or else S384 /= S384_St then
                  Fail ("SHA384_DIFF", "len=" & M_Len'Image & " split=" & Split'Image);
               end if;
            end;

            --  SHA-512 (one-shot + streaming split)
            declare
               S512, S512_St : SPARKTLSCrypto.Hashing.SHA512.Digest;
               B512          : Byte_Seq (0 .. 63);
               Ctx           : SPARKTLSCrypto.Hashing.SHA512.Context;
            begin
               SPARKTLSCrypto.Hashing.SHA512.Hash (S512, M);
               SPARKTLSCrypto.Hashing.SHA512.Init (Ctx);
               if Split > 0 then
                  SPARKTLSCrypto.Hashing.SHA512.Update (Ctx, M (0 .. Split - 1));
               end if;
               if Split < M_Len then
                  SPARKTLSCrypto.Hashing.SHA512.Update (Ctx, M (Split .. M_Len - 1));
               end if;
               SPARKTLSCrypto.Hashing.SHA512.Final (Ctx, S512_St);
               Bssl_SHA512 (Addr_Or_Null (M), size_t (M_Len), B512 (0)'Address);
               Evals := Evals + 2;
               if Byte_Seq (S512) /= B512 or else S512 /= S512_St then
                  Fail ("SHA512_DIFF", "len=" & M_Len'Image & " split=" & Split'Image);
               end if;
            end;

            --  HMAC-SHA256 & HMAC-SHA384 (including keys > block size!)
            declare
               K_Len : constant N32 :=
                 (case It mod 5 is
                     when 0 => 0,
                     when 1 => 32,
                     when 2 => 64,
                     when 3 => 65,
                     when others => 135);
               K     : Byte_Seq (0 .. K_Len - 1);
               SH256 : SPARKTLSCrypto.Hashing.SHA256.Digest;
               BH256 : Byte_Seq (0 .. 31);
               SH384 : SPARKTLSCrypto.HMAC384.Digest_384;
               BH384 : Byte_Seq (0 .. 47);
            begin
               if K_Len > 0 then Fill_Rand (K); end if;
               SPARKTLSCrypto.MAC.HMAC_SHA_256 (SH256, M, K);
               if Bssl_HMAC (0, Addr_Or_Null (K), size_t (K_Len), Addr_Or_Null (M), size_t (M_Len), BH256 (0)'Address) = 1 then
                  Evals := Evals + 1;
                  if Byte_Seq (SH256) /= BH256 then
                     Fail ("HMAC256_DIFF", "klen=" & K_Len'Image & " mlen=" & M_Len'Image);
                  end if;
               end if;

               SPARKTLSCrypto.HMAC384.HMAC_SHA_384 (SH384, M, K);
               if Bssl_HMAC (1, Addr_Or_Null (K), size_t (K_Len), Addr_Or_Null (M), size_t (M_Len), BH384 (0)'Address) = 1 then
                  Evals := Evals + 1;
                  if Byte_Seq (SH384) /= BH384 then
                     Fail ("HMAC384_DIFF", "klen=" & K_Len'Image & " mlen=" & M_Len'Image);
                  end if;
               end if;
            end;

            --  HKDF-SHA256 & HKDF-SHA384
            declare
               Salt_Len : constant N32 := N32 (Rand_Mod (64));
               Info_Len : constant N32 := N32 (Rand_Mod (64));
               OKM_Len  : constant N32 := 1 + N32 (Rand_Mod (120));
               Salt     : Byte_Seq (0 .. Salt_Len - 1);
               Info     : Byte_Seq (0 .. Info_Len - 1);
               PRK256   : SPARKTLSCrypto.Hashing.SHA256.Digest;
               OKM256   : SPARKTLSCrypto.HKDF.OKM_Seq (0 .. SPARKTLSCrypto.HKDF.OKM_Index (OKM_Len - 1));
               B_OKM    : Byte_Seq (0 .. OKM_Len - 1);
               PRK384   : SPARKTLSCrypto.HMAC384.Digest_384;
               OKM384   : SPARKTLSCrypto.HKDF384.OKM384_Seq (0 .. SPARKTLSCrypto.HKDF384.OKM384_Index (OKM_Len - 1));
            begin
               if Salt_Len > 0 then Fill_Rand (Salt); end if;
               if Info_Len > 0 then Fill_Rand (Info); end if;

               SPARKTLSCrypto.HKDF.Extract (PRK256, M, Salt);
               SPARKTLSCrypto.HKDF.Expand (OKM256, PRK256, Info);
               if Bssl_HKDF (0, Addr_Or_Null (M), size_t (M_Len),
                             Addr_Or_Null (Salt), size_t (Salt_Len),
                             Addr_Or_Null (Info), size_t (Info_Len),
                             B_OKM (0)'Address, size_t (OKM_Len)) = 1
               then
                  Evals := Evals + 1;
                  if Byte_Seq (OKM256) /= B_OKM then
                     Fail ("HKDF256_DIFF", "okm=" & OKM_Len'Image);
                  end if;
               end if;

               SPARKTLSCrypto.HKDF384.Extract (PRK384, M, Salt);
               SPARKTLSCrypto.HKDF384.Expand (OKM384, PRK384, Info);
               if Bssl_HKDF (1, Addr_Or_Null (M), size_t (M_Len),
                             Addr_Or_Null (Salt), size_t (Salt_Len),
                             Addr_Or_Null (Info), size_t (Info_Len),
                             B_OKM (0)'Address, size_t (OKM_Len)) = 1
               then
                  Evals := Evals + 1;
                  if Byte_Seq (OKM384) /= B_OKM then
                     Fail ("HKDF384_DIFF", "okm=" & OKM_Len'Image);
                  end if;
               end if;
            end;

            --  Poly1305 (non-empty M)
            if M_Len > 0 then
               declare
                  PK_Raw : Bytes_32;
                  PK     : SPARKNaCl.MAC.Poly_1305_Key;
                  ST, BT : Bytes_16;
               begin
                  Fill_Rand (Byte_Seq (PK_Raw));
                  SPARKNaCl.MAC.Construct (PK, PK_Raw);
                  SPARKTLSCrypto.Poly1305.Onetimeauth (ST, M, PK);
                  Bssl_Poly1305 (PK_Raw (0)'Address, M (0)'Address, size_t (M_Len), BT (0)'Address);
                  Evals := Evals + 1;
                  if ST /= BT then
                     Fail ("POLY1305_DIFF", "len=" & M_Len'Image);
                  end if;
               end;
            end if;

            --  Base64 encode/decode/validate + adversarial mutated strings
            if M_Len <= 200 then
               declare
                  Enc_Max : constant Natural := SPARKTLSCrypto.Base64.Encoded_Length (Natural (M_Len)) + 4;
                  S_Enc   : String (1 .. Natural'Max (1, Enc_Max));
                  S_ELen  : Natural;
                  B_Enc   : Byte_Seq (0 .. N32 (Natural'Max (1, Enc_Max)));
                  B_ELen  : size_t;
               begin
                  SPARKTLSCrypto.Base64.Encode (M, S_Enc, S_ELen);
                  B_ELen := Bssl_Base64_Encode (Addr_Or_Null (M), size_t (M_Len), B_Enc (0)'Address);
                  Evals := Evals + 1;
                  if Natural (B_ELen) /= S_ELen then
                     Fail ("B64_ENC_LEN", "S=" & S_ELen'Image & " B=" & B_ELen'Image);
                  elsif S_ELen > 0 then
                     for I in 1 .. S_ELen loop
                        if Character'Pos (S_Enc (I)) /= Natural (B_Enc (N32 (I - 1))) then
                           Fail ("B64_ENC_DIFF", "len=" & M_Len'Image);
                           exit;
                        end if;
                     end loop;

                     --  Mutate encoded string (including trailing pad bits!) and compare Validate vs EVP_DecodeBase64
                     declare
                        Mut_S  : String (1 .. S_ELen) := S_Enc (1 .. S_ELen);
                        Mut_B  : Byte_Seq (0 .. N32 (S_ELen - 1));
                        S_Val  : Boolean;
                        B_Out  : Byte_Seq (0 .. N32 (S_ELen));
                        B_OLen : aliased size_t := 0;
                        B_Val  : Boolean;
                        S_Out  : Byte_Seq (0 .. N32 (S_ELen));
                        S_OLen : Natural;
                     begin
                        if It mod 2 = 0 then
                           --  Mutate near the end to exercise padding & trailing-bit checks
                           declare
                              Pos : constant Positive := Positive'Max (1, S_ELen - Rand_Mod (4));
                              Al  : constant String := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/= !@";
                           begin
                              Mut_S (Pos) := Al (1 + Rand_Mod (Al'Length));
                           end;
                        end if;
                        for I in 1 .. S_ELen loop
                           Mut_B (N32 (I - 1)) := Byte (Character'Pos (Mut_S (I)));
                        end loop;
                        S_Val := SPARKTLSCrypto.Base64.Validate (Mut_S);
                        B_Val := Bssl_Base64_Decode
                          (Mut_B (0)'Address, size_t (S_ELen), B_Out (0)'Address,
                           size_t (B_Out'Length), B_OLen'Access) = 1;
                        Evals := Evals + 1;
                        if S_Val /= B_Val then
                           --  SPARK strictly enforces RFC 4648 §3.5 canonical zero
                           --  padding bits; BoringSSL EVP_DecodeBase64 ignores non-zero
                           --  pad bits. Flag ANY other Base64 divergence!
                           declare
                              Is_Nonzero_Pad : constant Boolean :=
                                (not S_Val) and then B_Val and then S_ELen >= 4
                                and then
                                  ((Mut_S (S_ELen - 1) = '='
                                    and then Mut_S (S_ELen - 2) not in 'A' | 'Q' | 'g' | 'w')
                                   or else
                                   (Mut_S (S_ELen) = '='
                                    and then Mut_S (S_ELen - 1) /= '='
                                    and then Mut_S (S_ELen - 1) not in
                                      'A' | 'E' | 'I' | 'M' | 'Q' | 'U' | 'Y' | 'c'
                                      | 'g' | 'k' | 'o' | 's' | 'w' | '0' | '4' | '8'));
                           begin
                              if not Is_Nonzero_Pad then
                                 Fail ("B64_VAL_DIFF", "S=" & S_Val'Image & " B=" & B_Val'Image & " str=" & Mut_S);
                              end if;
                           end;
                        elsif S_Val then
                           SPARKTLSCrypto.Base64.Decode
                             (SPARKTLSCrypto.Base64.Base64_String (Mut_S), S_Out, S_OLen);
                           if S_OLen /= Natural (B_OLen)
                             or else (S_OLen > 0 and then S_Out (0 .. N32 (S_OLen - 1)) /= B_Out (0 .. N32 (S_OLen - 1)))
                           then
                              Fail ("B64_DEC_DIFF", "len=" & S_OLen'Image);
                           end if;
                        end if;
                     end;
                  end if;
               end;
            end if;
         end;
      end loop;
      Put_Line ("[hash_kdf_mac] Evaluated" & Evals'Image & " SHA/HMAC/HKDF/Poly1305/Base64 checks.");
   end Fuzz_Hash_KDF_MAC;

   Mode  : constant String :=
     (if Ada.Command_Line.Argument_Count >= 1 then Ada.Command_Line.Argument (1) else "all");
   Iters : constant Natural :=
     (if Ada.Command_Line.Argument_Count >= 2 then Natural'Value (Ada.Command_Line.Argument (2)) else 1000);
begin
   if Mode = "rsa" or Mode = "all" then
      Fuzz_RSA (Iters);
   end if;
   if Mode = "ecdsa" or Mode = "all" then
      Fuzz_ECDSA (Iters);
   end if;
   if Mode = "ecdhe" or Mode = "all" then
      Fuzz_ECDHE (Iters);
   end if;
   if Mode = "ed25519" or Mode = "all" then
      Fuzz_Ed25519 (Iters);
   end if;
   if Mode = "aead" or Mode = "all" then
      Fuzz_AEAD (Iters);
   end if;
   if Mode = "hash_kdf_mac" or Mode = "all" then
      Fuzz_Hash_KDF_MAC (Iters);
   end if;

   Put_Line ("=== diff_fuzz_crypto (" & Mode & "):" & Failures'Image & " divergences ===");
   if Failures > 0 then
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
exception
   when E : others =>
      Put_Line ("UNHANDLED EXCEPTION: " & Ada.Exceptions.Exception_Information (E));
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
end Diff_Fuzz_Crypto;
