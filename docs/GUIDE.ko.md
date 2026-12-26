# 설치 및 사용 안내

프로그래밍 경험이 많지 않아도 순서대로 진행하면 사용할 수 있습니다.

## 1. Python에서 시작하기

1. [python.org](https://www.python.org/downloads/)에서 Python을 설치합니다. Windows는 설치 첫 화면에서 **Add python.exe to PATH**를 선택합니다.
2. 명령 프롬프트를 실행합니다. Windows는 시작 메뉴에서 `cmd`, macOS는 `터미널`입니다.
3. 다음 명령으로 설치합니다.

   ```bash
   pip install planet-osf
   ```

4. 메모장이나 VS Code에 아래 내용을 입력하고 `hello.py`로 저장합니다.

   ```python
   import osf

   key = osf.new_key()                     # 256비트 비밀 키 생성
   box = osf.encrypt(key, "기밀 문서")       # 암호화
   print(box)                              # 암호문
   print(osf.decrypt_text(key, box))       # 무결성 검증 후 복호화
   ```

5. 저장한 폴더에서 `python hello.py`를 실행합니다.

## 2. 프로그래밍 없이 파일 암호화하기

`pip install planet-osf`를 완료했다면 명령만으로 사용할 수 있습니다.

```bash
osf keygen my.key
osf encrypt my.key 사진.jpg 사진.osf
osf decrypt my.key 사진.osf 사진복원.jpg
```

`my.key`는 비밀 키 파일입니다. **분실하면 복호화할 수 없고, 유출되면 누구나 복호화할 수 있습니다.** 암호화한 파일과 다른 매체에 보관하세요. `osf keygen --password my.key`로 생성하면 키 파일을 비밀번호로 보호합니다.

설치 없이 브라우저에서 처리하려면 [암호화 페이지](https://planet.winnerbrothers.org/demo/encrypt)를 사용할 수 있습니다. 파일은 서버로 전송되지 않습니다.

## 3. PHP에서 사용하기

1. [osf.php](https://raw.githubusercontent.com/winnerbrothers/osf/v0.3.2/php/osf.php)를 내려받아 PHP 프로젝트에 넣습니다. 파일 하나로 동작합니다.
2. 다음과 같이 호출합니다. PHP 8.1 이상이 필요합니다.

   ```php
   require 'osf.php';

   $key = osf_new_key();                         // 최초 1회 생성 후 안전하게 보관
   $box = osf_encrypt($key, '개인정보');          // 데이터베이스에 저장할 값
   echo osf_decrypt($key, $box);                 // 개인정보
   ```

비밀 키는 웹에서 접근할 수 있는 폴더나 GitHub에 저장하지 말고, 서버의 환경 변수나 비밀 관리 서비스에 보관하세요.

JavaScript, Java, C#, Go, Rust, C 설치 방법은 [Installation](INSTALL.md)에 있습니다.

## 4. 웹사이트 로그인에 적용하기

실행 가능한 예제가 포함되어 있습니다. [GitHub 페이지](https://github.com/winnerbrothers/osf)에서 **Code → Download ZIP**으로 내려받아 압축을 해제하고 해당 폴더에서 실행합니다.

| 언어 | 실행 명령 | 브라우저 주소 |
|---|---|---|
| Python | `python examples/python/web_login.py` | http://localhost:8421 |
| PHP | `php -S localhost:8422 examples/php/web_login.php` | http://localhost:8422 |

등록하면 키가 브라우저에 추출 불가 형식으로 저장되고, 이후에는 비밀번호 없이 상호인증으로 로그인합니다. 기존 사이트에 적용할 때는 예제 파일을 수정하는 방법이 가장 빠릅니다.

운영 환경에서는 다음 사항을 지켜야 합니다.

- HTTPS로만 서비스합니다.
- 서버 마스터 키를 `OSF_MASTER_KEY` 환경 변수로 전달하고 데이터베이스와 분리하여 보관합니다.
- 기기를 분실한 사용자의 본인 확인과 키 재발급 절차를 마련합니다.

## 5. 드론·장비 통신 시험

내려받은 폴더에서 실행하면 지상국, 드론, 공격자, 전파 방해를 한 컴퓨터 안에서 재현합니다.

```bash
python examples/python/drone_link.py
```

위조·변조·재전송된 명령은 실행되지 않으며, 통신이 완전히 차단되면 드론의 상태가 `return_home`으로 전환됩니다.

## 6. 문제 해결

| 증상 | 조치 |
|---|---|
| `pip`을 찾을 수 없음 | `python -m pip install planet-osf` (Windows는 `py -m pip install planet-osf`) |
| `osf`를 찾을 수 없음 | `python -m osf`로 실행 |
| `InvalidKey` | `osfk_`로 시작하는 키 전체가 입력되었는지 확인 |
| `Rejected` | 키가 일치하지 않거나 데이터가 변조된 상태입니다. 우회하여 복호화하는 방법은 없습니다 |
| 브라우저의 WebCrypto 오류 | `https://` 또는 `localhost` 주소로 접속 |

개인 학습과 연구 등 비상업적 이용은 무료입니다. 기업 업무나 상업 서비스에는 [상업 라이선스](../LICENSE-COMMERCIAL.md)가 필요합니다.
전체 기능은 [API 문서](API.md), 보안 근거와 한계는 [보안 원리](WHY-SECURE.ko.md)를 참고하세요.
