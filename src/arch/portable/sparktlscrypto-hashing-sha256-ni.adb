--  Portable pure-Ada stub for SPARKTLSCrypto.Hashing.SHA256.NI.
--  Always reports Has_SHA_NI = False so callers stay on the proven software
--  SHA-256 block compression path.

package body SPARKTLSCrypto.Hashing.SHA256.NI with
   SPARK_Mode => On
is
   function Has_SHA_NI return Boolean is (False);

   procedure Process_Block
     (S    : in out State_Array;
      Data : Byte_Seq;
      Pos  : N32)
   is
   begin
      null;
   end Process_Block;

end SPARKTLSCrypto.Hashing.SHA256.NI;
