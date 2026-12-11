--  Portable pure-Ada body for SPARKTLSCrypto.ChaCha20_AVX512 (never selected
--  when Has_AVX512_ChaCha20 = False).

package body SPARKTLSCrypto.ChaCha20_AVX512 with
   SPARK_Mode => On
is

   procedure Encrypt_1024_InPlace
     (Buf     : in out Byte_Seq;
      K       : in     Bytes_32;
      N       : in     Bytes_12;
      Counter : in     Unsigned_32)
   is
      pragma Unreferenced (Buf, K, N, Counter);
   begin
      null;
   end Encrypt_1024_InPlace;

end SPARKTLSCrypto.ChaCha20_AVX512;
