--  Portable pure-Ada body for SPARKTLSCrypto.GHASH_NI (never selected when
--  Has_PCLMULQDQ = False).

package body SPARKTLSCrypto.GHASH_NI with
   SPARK_Mode => On
is

   function GF128_Mul (X : Bytes_16; Y : Bytes_16) return Bytes_16 is
      pragma Unreferenced (X, Y);
   begin
      return (others => 0);
   end GF128_Mul;

   procedure Compute_H_Powers
     (H        : in  Bytes_16;
      H_Powers : out Pre_H_Powers)
   is
      pragma Unreferenced (H);
   begin
      H_Powers := (others => 0);
   end Compute_H_Powers;

   procedure GHASH_4_Blocks
     (S        : in out Bytes_16;
      Blocks   : in     Byte_Seq;
      H_Powers : in     Pre_H_Powers)
   is
      pragma Unreferenced (S, Blocks, H_Powers);
   begin
      null;
   end GHASH_4_Blocks;

end SPARKTLSCrypto.GHASH_NI;
