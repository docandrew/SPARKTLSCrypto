--  Portable pure-Ada body for SPARKTLSCrypto.AES_NI (never selected when
--  Has_AESNI = False; Mask_Bytes provides portable constant-time masking).

package body SPARKTLSCrypto.AES_NI with
   SPARK_Mode => On
is

   procedure Cipher_128
     (Output     :    out Bytes_16;
      Input      : in     Bytes_16;
      Round_Keys : in     SPARKNaCl.AES.AES128_Round_Keys)
   is
      pragma Unreferenced (Input, Round_Keys);
   begin
      Output := (others => 0);
   end Cipher_128;

   procedure Cipher_256
     (Output     :    out Bytes_16;
      Input      : in     Bytes_16;
      Round_Keys : in     SPARKNaCl.AES.AES256_Round_Keys)
   is
      pragma Unreferenced (Input, Round_Keys);
   begin
      Output := (others => 0);
   end Cipher_256;

   procedure Pre_Swap_RKs_128
     (Source : in     SPARKNaCl.AES.AES128_Round_Keys;
      Dest   :    out Pre_Swapped_RKs_128)
   is
      pragma Unreferenced (Source);
   begin
      Dest := (others => 0);
   end Pre_Swap_RKs_128;

   procedure Pre_Swap_RKs_256
     (Source : in     SPARKNaCl.AES.AES256_Round_Keys;
      Dest   :    out Pre_Swapped_RKs_256)
   is
      pragma Unreferenced (Source);
   begin
      Dest := (others => 0);
   end Pre_Swap_RKs_256;

   procedure Cipher_128_PreSw
     (Output :    out Bytes_16;
      Input  : in     Bytes_16;
      Pre_RK : in     Pre_Swapped_RKs_128)
   is
      pragma Unreferenced (Input, Pre_RK);
   begin
      Output := (others => 0);
   end Cipher_128_PreSw;

   procedure Cipher_256_PreSw
     (Output :    out Bytes_16;
      Input  : in     Bytes_16;
      Pre_RK : in     Pre_Swapped_RKs_256)
   is
      pragma Unreferenced (Input, Pre_RK);
   begin
      Output := (others => 0);
   end Cipher_256_PreSw;

   procedure Cipher_4x_128_PreSw
     (Output : out Bytes_64;
      Input  : in  Bytes_64;
      Pre_RK : in  Pre_Swapped_RKs_128)
   is
      pragma Unreferenced (Input, Pre_RK);
   begin
      Output := (others => 0);
   end Cipher_4x_128_PreSw;

   procedure Cipher_4x_256_PreSw
     (Output : out Bytes_64;
      Input  : in  Bytes_64;
      Pre_RK : in  Pre_Swapped_RKs_256)
   is
      pragma Unreferenced (Input, Pre_RK);
   begin
      Output := (others => 0);
   end Cipher_4x_256_PreSw;

   procedure Cipher_4x_128_PreSw_XOR
     (Buf     : in out Byte_Seq;
      Counter : in     Bytes_64;
      Pre_RK  : in     Pre_Swapped_RKs_128)
   is
      pragma Unreferenced (Buf, Counter, Pre_RK);
   begin
      null;
   end Cipher_4x_128_PreSw_XOR;

   procedure Cipher_4x_256_PreSw_XOR
     (Buf     : in out Byte_Seq;
      Counter : in     Bytes_64;
      Pre_RK  : in     Pre_Swapped_RKs_256)
   is
      pragma Unreferenced (Buf, Counter, Pre_RK);
   begin
      null;
   end Cipher_4x_256_PreSw_XOR;

   procedure Encrypt_GCM_Stripe_4_128
     (Buf      : in out Byte_Seq;
      S        : in out Bytes_16;
      Counter  : in     Bytes_64;
      Pre_RK   : in     Pre_Swapped_RKs_128;
      H_Powers : in     Pre_H_Powers)
   is
      pragma Unreferenced (Buf, S, Counter, Pre_RK, H_Powers);
   begin
      null;
   end Encrypt_GCM_Stripe_4_128;

   procedure Encrypt_GCM_Stripe_4_256
     (Buf      : in out Byte_Seq;
      S        : in out Bytes_16;
      Counter  : in     Bytes_64;
      Pre_RK   : in     Pre_Swapped_RKs_256;
      H_Powers : in     Pre_H_Powers)
   is
      pragma Unreferenced (Buf, S, Counter, Pre_RK, H_Powers);
   begin
      null;
   end Encrypt_GCM_Stripe_4_256;

   procedure Encrypt_GHASH_Pipelined_4_128
     (Buf      : in out Byte_Seq;
      S        : in out Bytes_16;
      Counter  : in     Bytes_64;
      Pre_RK   : in     Pre_Swapped_RKs_128;
      H_Powers : in     Pre_H_Powers)
   is
      pragma Unreferenced (Buf, S, Counter, Pre_RK, H_Powers);
   begin
      null;
   end Encrypt_GHASH_Pipelined_4_128;

   procedure Encrypt_GHASH_Pipelined_4_256
     (Buf      : in out Byte_Seq;
      S        : in out Bytes_16;
      Counter  : in     Bytes_64;
      Pre_RK   : in     Pre_Swapped_RKs_256;
      H_Powers : in     Pre_H_Powers)
   is
      pragma Unreferenced (Buf, S, Counter, Pre_RK, H_Powers);
   begin
      null;
   end Encrypt_GHASH_Pipelined_4_256;

   procedure Build_Ctr_Block_4
     (CB      : in out Bytes_16;
      Counter :    out Bytes_64)
   is
      pragma Unreferenced (CB);
   begin
      Counter := (others => 0);
   end Build_Ctr_Block_4;

   procedure Decrypt_GCM_Stripe_4_128
     (Buf      : in out Byte_Seq;
      S        : in out Bytes_16;
      CB       : in out Bytes_16;
      Pre_RK   : in     Pre_Swapped_RKs_128;
      H_Powers : in     Pre_H_Powers)
   is
      pragma Unreferenced (Buf, S, CB, Pre_RK, H_Powers);
   begin
      null;
   end Decrypt_GCM_Stripe_4_128;

   procedure Decrypt_GCM_Stripe_4_256
     (Buf      : in out Byte_Seq;
      S        : in out Bytes_16;
      CB       : in out Bytes_16;
      Pre_RK   : in     Pre_Swapped_RKs_256;
      H_Powers : in     Pre_H_Powers)
   is
      pragma Unreferenced (Buf, S, CB, Pre_RK, H_Powers);
   begin
      null;
   end Decrypt_GCM_Stripe_4_256;

   procedure Mask_Bytes (Buf : in out Byte_Seq; Mask : in Byte) is
   begin
      for I in Buf'Range loop
         Buf (I) := Buf (I) and Mask;
         pragma Loop_Invariant
           ((if Mask = 0 then (for all J in Buf'First .. I => Buf (J) = 0))
            and then
            (if Mask = 16#FF# then Buf = Buf'Loop_Entry));
      end loop;
   end Mask_Bytes;

end SPARKTLSCrypto.AES_NI;
