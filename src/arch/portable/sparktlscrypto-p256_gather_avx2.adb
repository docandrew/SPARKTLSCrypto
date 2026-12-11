--  Portable pure-Ada body for SPARKTLSCrypto.P256_Gather_AVX2 (never
--  selected when CPU.Has_AVX2 = False).

package body SPARKTLSCrypto.P256_Gather_AVX2 with
   SPARK_Mode => On
is

   procedure Gather
     (Dst : out Affine_Mont;
      Row : in  Window_Row;
      Mag : in  Unsigned_32)
   is
      pragma Unreferenced (Row, Mag);
   begin
      Dst := (X => (others => 0), Y => (others => 0));
   end Gather;

end SPARKTLSCrypto.P256_Gather_AVX2;
