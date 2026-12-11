--  Portable pure-Ada body for SPARKTLSCrypto.Poly1305_AVX512_IFMA (never
--  selected when Has_AVX512_IFMA_Poly1305 = False).

package body SPARKTLSCrypto.Poly1305_AVX512_IFMA with
   SPARK_Mode => On
is

   procedure Onetimeauth
     (Output :    out Bytes_16;
      M      : in     Byte_Seq;
      K      : in     SPARKNaCl.MAC.Poly_1305_Key)
   is
      pragma Unreferenced (M, K);
   begin
      Output := (others => 0);
   end Onetimeauth;

end SPARKTLSCrypto.Poly1305_AVX512_IFMA;
