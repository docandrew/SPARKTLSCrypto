--  SPARKTLS MAC — HMAC-SHA-256 (body)
--
--  Derived from SPARKNaCl.MAC (R. Chapman, MIT license).
--  Uses streaming SHA-256 on SHA-NI hosts to avoid concatenation
--  allocations; otherwise delegates to SPARKNaCl's software HMAC.

with SPARKNaCl.MAC;

package body SPARKTLSCrypto.MAC with
   SPARK_Mode => On
is
   procedure HMAC_SHA_256 (Output : out Hashing.SHA256.Digest;
                           M      : in  Byte_Seq;
                           K      : in  Byte_Seq)
   is
      use Hashing.SHA256;

      IPad : Bytes_64 := (others => 16#36#);
      OPad : Bytes_64 := (others => 16#5C#);
      Key  : Bytes_64 := (others => 0);
      Inner_Hash : Digest;
      Ctx : Context;
   begin
      if not Has_HW_Accel then
         SPARKNaCl.MAC.HMAC_SHA_256 (Output, M, K);
         return;
      end if;

      --  Key longer than block size: hash it first
      if K'Length > 64 then
         Hash (Key (0 .. 31), K);
      elsif K'Length > 0 then
         Key (K'Range) := K;
      end if;

      for I in Index_64'Range loop
         IPad (I) := IPad (I) xor Key (I);
         OPad (I) := OPad (I) xor Key (I);
      end loop;

      --  Inner hash: H(ipad || message) — streaming avoids concat
      Init (Ctx);
      Update (Ctx, Byte_Seq (IPad));
      Update (Ctx, M);
      Final (Ctx, Inner_Hash);

      --  Outer hash: H(opad || inner_hash) — streaming avoids concat
      Init (Ctx);
      Update (Ctx, Byte_Seq (OPad));
      Update (Ctx, Byte_Seq (Inner_Hash));
      Final (Ctx, Output);

      --  Scrub key-derived pads, key buffer, inner digest, and hash state.
      pragma Warnings (GNATprove, Off, "statement has no effect");
      pragma Warnings (GNATprove, Off, "unused assignment");
      pragma Warnings (GNATprove, Off, "*is set by*");
      SPARKNaCl.Sanitize (Byte_Seq (IPad));
      SPARKNaCl.Sanitize (Byte_Seq (OPad));
      SPARKNaCl.Sanitize (Byte_Seq (Key));
      SPARKNaCl.Sanitize (Byte_Seq (Inner_Hash));
      IPad       := (others => 0);
      OPad       := (others => 0);
      Key        := (others => 0);
      Inner_Hash := (others => 0);
      Init (Ctx);
      pragma Inspection_Point (IPad, OPad, Key, Inner_Hash, Ctx);
      pragma Warnings (GNATprove, On, "*is set by*");
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Warnings (GNATprove, On, "statement has no effect");

      pragma Assert (Output'Initialized);
   end HMAC_SHA_256;

end SPARKTLSCrypto.MAC;
