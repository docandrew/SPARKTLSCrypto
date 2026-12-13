--  Portable pure-Ada body for SPARKTLSCrypto.AES_GCM_AVX2 (never selected
--  when Has_VAES_AVX2 = False).

package body SPARKTLSCrypto.AES_GCM_AVX2 with
   SPARK_Mode => On
is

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

   procedure Encrypt_CTR_16_128
     (Buf    : in out Byte_Seq;
      CB     : in out Bytes_16;
      Pre_RK : in     AES_NI.Pre_Swapped_RKs_128)
   is
      pragma Unreferenced (Buf, CB, Pre_RK);
   begin
      null;
   end Encrypt_CTR_16_128;

   procedure Encrypt_CTR_16_256
     (Buf    : in out Byte_Seq;
      CB     : in out Bytes_16;
      Pre_RK : in     AES_NI.Pre_Swapped_RKs_256)
   is
      pragma Unreferenced (Buf, CB, Pre_RK);
   begin
      null;
   end Encrypt_CTR_16_256;

   procedure Encrypt_GHASH_Pipelined_16_128
     (Buf      : in out Byte_Seq;
      S        : in out Bytes_16;
      CB       : in out Bytes_16;
      Pre_RK   : in     AES_NI.Pre_Swapped_RKs_128;
      H_Powers : in     Pre_H_Powers_16)
   is
      pragma Unreferenced (Buf, S, CB, Pre_RK, H_Powers);
   begin
      null;
   end Encrypt_GHASH_Pipelined_16_128;

   procedure Encrypt_GHASH_Pipelined_16_256
     (Buf      : in out Byte_Seq;
      S        : in out Bytes_16;
      CB       : in out Bytes_16;
      Pre_RK   : in     AES_NI.Pre_Swapped_RKs_256;
      H_Powers : in     Pre_H_Powers_16)
   is
      pragma Unreferenced (Buf, S, CB, Pre_RK, H_Powers);
   begin
      null;
   end Encrypt_GHASH_Pipelined_16_256;

   procedure GHASH_16_Blocks
     (Buf      : in     Byte_Seq;
      S        : in out Bytes_16;
      H_Powers : in     Pre_H_Powers_16)
   is
      pragma Unreferenced (Buf, S, H_Powers);
   begin
      null;
   end GHASH_16_Blocks;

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

end SPARKTLSCrypto.AES_GCM_AVX2;
