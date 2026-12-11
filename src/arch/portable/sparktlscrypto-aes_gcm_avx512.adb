--  Portable pure-Ada body for SPARKTLSCrypto.AES_GCM_AVX512 (never selected
--  when Has_AVX512_AES_GCM = False).

package body SPARKTLSCrypto.AES_GCM_AVX512 with
   SPARK_Mode => On
is

   procedure Cipher_16x_128_VAES
     (Output : out Bytes_256;
      Input  : in  Bytes_256;
      Pre_RK : in  SPARKTLSCrypto.AES_NI.Pre_Swapped_RKs_128)
   is
      pragma Unreferenced (Input, Pre_RK);
   begin
      Output := (others => 0);
   end Cipher_16x_128_VAES;

   procedure Cipher_16x_256_VAES
     (Output : out Bytes_256;
      Input  : in  Bytes_256;
      Pre_RK : in  SPARKTLSCrypto.AES_NI.Pre_Swapped_RKs_256)
   is
      pragma Unreferenced (Input, Pre_RK);
   begin
      Output := (others => 0);
   end Cipher_16x_256_VAES;

   procedure Build_Ctr_Block_16
     (CB      : in out Bytes_16;
      Counter :    out Bytes_256)
   is
      pragma Unreferenced (CB);
   begin
      Counter := (others => 0);
   end Build_Ctr_Block_16;

   procedure Cipher_16x_128_VAES_XOR
     (Buf     : in out Byte_Seq;
      Counter : in     Bytes_256;
      Pre_RK  : in     SPARKTLSCrypto.AES_NI.Pre_Swapped_RKs_128)
   is
      pragma Unreferenced (Buf, Counter, Pre_RK);
   begin
      null;
   end Cipher_16x_128_VAES_XOR;

   procedure Cipher_16x_256_VAES_XOR
     (Buf     : in out Byte_Seq;
      Counter : in     Bytes_256;
      Pre_RK  : in     SPARKTLSCrypto.AES_NI.Pre_Swapped_RKs_256)
   is
      pragma Unreferenced (Buf, Counter, Pre_RK);
   begin
      null;
   end Cipher_16x_256_VAES_XOR;

   procedure Compute_H_Powers_16
     (H        : in  Bytes_16;
      H_Powers : out Pre_H_Powers_16)
   is
      pragma Unreferenced (H);
   begin
      H_Powers := (others => 0);
   end Compute_H_Powers_16;

   procedure GHASH_16_Blocks
     (S        : in out Bytes_16;
      Blocks   : in     Byte_Seq;
      H_Powers : in     Pre_H_Powers_16)
   is
      pragma Unreferenced (S, Blocks, H_Powers);
   begin
      null;
   end GHASH_16_Blocks;

   procedure Encrypt_GCM_Stripe_16_128
     (Buf      : in out Byte_Seq;
      S        : in out Bytes_16;
      Counter  : in     Bytes_256;
      Pre_RK   : in     AES_NI.Pre_Swapped_RKs_128;
      H_Powers : in     Pre_H_Powers_16)
   is
      pragma Unreferenced (Buf, S, Counter, Pre_RK, H_Powers);
   begin
      null;
   end Encrypt_GCM_Stripe_16_128;

   procedure Encrypt_GCM_Stripe_16_256
     (Buf      : in out Byte_Seq;
      S        : in out Bytes_16;
      Counter  : in     Bytes_256;
      Pre_RK   : in     AES_NI.Pre_Swapped_RKs_256;
      H_Powers : in     Pre_H_Powers_16)
   is
      pragma Unreferenced (Buf, S, Counter, Pre_RK, H_Powers);
   begin
      null;
   end Encrypt_GCM_Stripe_16_256;

   procedure Decrypt_GCM_Stripe_16_128
     (Buf      : in out Byte_Seq;
      S        : in out Bytes_16;
      CB       : in out Bytes_16;
      Pre_RK   : in     AES_NI.Pre_Swapped_RKs_128;
      H_Powers : in     Pre_H_Powers_16)
   is
      pragma Unreferenced (Buf, S, CB, Pre_RK, H_Powers);
   begin
      null;
   end Decrypt_GCM_Stripe_16_128;

   procedure Decrypt_GCM_Stripe_16_256
     (Buf      : in out Byte_Seq;
      S        : in out Bytes_16;
      CB       : in out Bytes_16;
      Pre_RK   : in     AES_NI.Pre_Swapped_RKs_256;
      H_Powers : in     Pre_H_Powers_16)
   is
      pragma Unreferenced (Buf, S, CB, Pre_RK, H_Powers);
   begin
      null;
   end Decrypt_GCM_Stripe_16_256;

   procedure Decrypt_GCM_Stripe_32_128
     (Buf      : in out Byte_Seq;
      S        : in out Bytes_16;
      CB       : in out Bytes_16;
      Pre_RK   : in     AES_NI.Pre_Swapped_RKs_128;
      H_Powers : in     Pre_H_Powers_32)
   is
      pragma Unreferenced (Buf, S, CB, Pre_RK, H_Powers);
   begin
      null;
   end Decrypt_GCM_Stripe_32_128;

   procedure Decrypt_GCM_Stripe_32_256
     (Buf      : in out Byte_Seq;
      S        : in out Bytes_16;
      CB       : in out Bytes_16;
      Pre_RK   : in     AES_NI.Pre_Swapped_RKs_256;
      H_Powers : in     Pre_H_Powers_32)
   is
      pragma Unreferenced (Buf, S, CB, Pre_RK, H_Powers);
   begin
      null;
   end Decrypt_GCM_Stripe_32_256;

end SPARKTLSCrypto.AES_GCM_AVX512;
