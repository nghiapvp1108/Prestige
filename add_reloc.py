# add_reloc.py — thêm reloc table vào PE không có reloc
import struct, shutil, sys, os

def parse_pe(data):
    pe_off      = struct.unpack_from('<I', data, 0x3C)[0]
    num_sect    = struct.unpack_from('<H', data, pe_off+6)[0]
    opt_hdr_sz  = struct.unpack_from('<H', data, pe_off+0x14)[0]
    opt_off     = pe_off + 0x18
    image_base  = struct.unpack_from('<Q', data, opt_off+0x18)[0]
    image_size  = struct.unpack_from('<I', data, opt_off+0x38)[0]
    file_align  = struct.unpack_from('<I', data, opt_off+0x3C)[0]  # SectionAlignment... no
    sect_align  = struct.unpack_from('<I', data, opt_off+0x20)[0]
    file_align  = struct.unpack_from('<I', data, opt_off+0x24)[0]
    sect_off    = opt_off + opt_hdr_sz
    sections = []
    for i in range(num_sect):
        s = sect_off + i*0x28
        sections.append({
            'name':      data[s:s+8],
            'vsize':     struct.unpack_from('<I', data, s+0x08)[0],
            'vrva':      struct.unpack_from('<I', data, s+0x0C)[0],
            'raw_size':  struct.unpack_from('<I', data, s+0x10)[0],
            'raw_off':   struct.unpack_from('<I', data, s+0x14)[0],
            'chars':     struct.unpack_from('<I', data, s+0x24)[0],
            'offset':    s,
        })
    return {
        'pe_off': pe_off, 'opt_off': opt_off,
        'num_sect': num_sect, 'opt_hdr_sz': opt_hdr_sz,
        'image_base': image_base, 'image_size': image_size,
        'sect_align': sect_align, 'file_align': file_align,
        'sections': sections, 'sect_off': sect_off,
    }

def align_up(val, align):
    return (val + align - 1) & ~(align - 1)

def scan_absolute_pointers(data, pe, image_base):
    """scan .text và .data sections tìm absolute 64-bit pointers trỏ vào image"""
    sections = pe['sections']
    image_end = image_base + pe['image_size']
    hits = {}  # rva → pointer_value

    for s in sections:
        name = s['name'].rstrip(b'\x00')
        # chỉ scan writable/executable sections
        if not s['raw_size']:
            continue
        raw  = s['raw_off']
        size = s['raw_size']
        vrva = s['vrva']
        for i in range(0, size - 8, 1):
            val = struct.unpack_from('<Q', data, raw + i)[0]
            if image_base <= val < image_end:
                rva = vrva + i
                hits[rva] = val
    print(f'[*] Found {len(hits)} absolute pointers')
    return hits

def build_reloc_table(pointer_rvas):
    """build IMAGE_BASE_RELOCATION blocks từ list of RVAs"""
    if not pointer_rvas:
        return b''
    
    sorted_rvas = sorted(pointer_rvas)
    blocks      = {}
    for rva in sorted_rvas:
        page = rva & ~0xFFF
        off  = rva & 0xFFF
        blocks.setdefault(page, []).append(off)
    
    result = bytearray()
    for page_rva in sorted(blocks):
        entries = blocks[page_rva]
        # pad to even count
        if len(entries) % 2:
            entries.append(0)  # type 0 = padding
        # each entry: type(4 bits) | offset(12 bits)
        # type 10 = IMAGE_REL_BASED_DIR64
        block = bytearray()
        for off in entries:
            entry = (10 << 12) | off
            block += struct.pack('<H', entry)
        # block header: VirtualAddress(4) + SizeOfBlock(4) + entries
        blk_size = 8 + len(block)
        result += struct.pack('<II', page_rva, blk_size)
        result += block
    
    # terminator
    result += struct.pack('<II', 0, 0)
    return bytes(result)

def add_reloc_section(src_path, dst_path):
    with open(src_path, 'rb') as f:
        data = bytearray(f.read())
    
    pe = parse_pe(bytes(data))
    print(f'[*] Image base:   0x{pe["image_base"]:X}')
    print(f'[*] Sections:     {pe["num_sect"]}')
    print(f'[*] File align:   0x{pe["file_align"]:X}')
    print(f'[*] Sect align:   0x{pe["sect_align"]:X}')

    # check existing reloc
    opt_off    = pe['opt_off']
    reloc_rva  = struct.unpack_from('<I', data, opt_off+0xB0)[0]
    reloc_size = struct.unpack_from('<I', data, opt_off+0xB4)[0]
    if reloc_rva:
        print(f'[!] Already has reloc table at RVA 0x{reloc_rva:X} size 0x{reloc_size:X}')
        print('    Nothing to do.')
        shutil.copy2(src_path, dst_path)
        return

    # scan for absolute pointers
    print('[*] Scanning for absolute 64-bit pointers...')
    hits = scan_absolute_pointers(bytes(data), pe, pe['image_base'])

    # build reloc table
    reloc_data = build_reloc_table(list(hits.keys()))
    print(f'[*] Reloc table size: 0x{len(reloc_data):X} bytes')

    # find last section to append after it
    sections    = pe['sections']
    last_sect   = max(sections, key=lambda s: s['raw_off'] + s['raw_size'])
    last_vrva   = max(sections, key=lambda s: s['vrva'] + s['vsize'])

    new_raw_off = align_up(last_sect['raw_off'] + last_sect['raw_size'], pe['file_align'])
    new_vrva    = align_up(last_vrva['vrva']    + last_vrva['vsize'],    pe['sect_align'])
    new_raw_sz  = align_up(len(reloc_data), pe['file_align'])
    new_vsz     = align_up(len(reloc_data), pe['sect_align'])

    print(f'[*] New .reloc section: RVA=0x{new_vrva:X} raw_off=0x{new_raw_off:X}')

    # build new section header
    # IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_DISCARDABLE | IMAGE_SCN_CNT_INITIALIZED_DATA
    chars = 0x42000040
    new_hdr = bytearray(0x28)
    new_hdr[0:8]    = b'.reloc\x00\x00'
    struct.pack_into('<I', new_hdr, 0x08, new_vsz)
    struct.pack_into('<I', new_hdr, 0x0C, new_vrva)
    struct.pack_into('<I', new_hdr, 0x10, new_raw_sz)
    struct.pack_into('<I', new_hdr, 0x14, new_raw_off)
    struct.pack_into('<I', new_hdr, 0x24, chars)

    # insert section header after last section header
    sect_hdr_end = pe['sect_off'] + pe['num_sect'] * 0x28
    data[sect_hdr_end:sect_hdr_end] = new_hdr

    # update num sections in COFF header
    struct.pack_into('<H', data, pe['pe_off']+6, pe['num_sect']+1)

    # update image size
    new_image_size = align_up(new_vrva + new_vsz, pe['sect_align'])
    struct.pack_into('<I', data, opt_off+0x38, new_image_size)

    # update data directory [5] = BaseReloc
    struct.pack_into('<I', data, opt_off+0xB0, new_vrva)
    struct.pack_into('<I', data, opt_off+0xB4, len(reloc_data))

    # set DLL characteristics: DYNAMIC_BASE (0x40)
    dll_chars = struct.unpack_from('<H', data, opt_off+0x46)[0]
    dll_chars |= 0x0040  # IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
    struct.pack_into('<H', data, opt_off+0x46, dll_chars)

    # pad file to new_raw_off then append reloc data
    if len(data) < new_raw_off:
        data += b'\x00' * (new_raw_off - len(data))
    reloc_padded = reloc_data + b'\x00' * (new_raw_sz - len(reloc_data))
    
    if len(data) > new_raw_off:
        data[new_raw_off:new_raw_off+new_raw_sz] = reloc_padded
    else:
        data += reloc_padded

    with open(dst_path, 'wb') as f:
        f.write(data)
    
    print(f'[+] Written: {dst_path}')
    print(f'[+] Reloc entries: {len(hits)}')
    print(f'[+] DLL now has DYNAMIC_BASE — can load at any address')

if __name__ == '__main__':
    src = sys.argv[1] if len(sys.argv) > 1 else r'C:\Program Files\Zulu\zulu-26\bin\prestige_inject.dll'
    dst = sys.argv[2] if len(sys.argv) > 2 else r'C:\prestige_patched.dll'
    add_reloc_section(src, dst)