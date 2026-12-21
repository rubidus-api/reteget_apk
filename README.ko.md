**한국어** | [English](README.md) — **ReteGet v0.7.0** — [Pages](https://rubidus-api.github.io/reteget_apk/) — [APK(Android 2.3+)](https://github.com/rubidus-api/reteget_apk/releases/download/v0.7.0/reteget-0.7.0.apk) · [매뉴얼](https://rubidus-api.github.io/reteget_apk/ko/manual/)

# ReteGet

<img src="docs/assets/icon.svg" alt="ReteGet 아이콘" width="128" height="128" align="right"> **오래된 안드로이드 기기를 위한 간단한 HTTPS 파일 다운로더.** 오래된 안드로이드 스마트폰에서도 HTTPS로 파일을 받을 수 있습니다. 더불어 편리한 APK 설치를 위한 기능을 함께 제공합니다. 최신 릴리즈를 찾아 받고, 확인하고, 설치 화면으로 넘겨 줍니다. PC도, ADB도, 앱 마켓도 필요 없습니다.

[제품 홈페이지](https://rubidus-api.github.io/reteget_apk/ko/) · [사용 설명서](https://rubidus-api.github.io/reteget_apk/ko/manual/) · [PDF](https://rubidus-api.github.io/reteget_apk/manual/reteget-manual-ko.pdf) · [F-Droid](https://f-droid.org/packages/com.reteget/)

<p align="center">
  <img src="docs/screenshots/screenshot_queue-0.3.1.png" alt="안드로이드 2.3의 ReteGet 다운로드 큐: 진행 중인 항목, 다시 시도할 수 있는 실패 항목, 완료 항목" width="200">
  &nbsp;
  <img src="docs/screenshots/screenshot_template-0.4.0.png" alt="안드로이드 2.3의 ReteGet URL 템플릿, 버전 입력칸, 완성된 주소와 옵션" width="200">
  &nbsp;
  <img src="docs/screenshots/screenshot_presets-0.4.0.png" alt="안드로이드 2.3의 ReteGet 기본 rete 프리셋: Latest, 찾아볼 페이지, 체크섬, 서명자" width="200">
  &nbsp;
  <img src="docs/screenshots/screenshot_edit-0.4.0.png" alt="안드로이드 2.3에서 ReteGet 프리셋 편집: 이름, 주소 패턴, 찾아볼 페이지" width="200">
  <br>
  <sub>안드로이드 2.3 진저브레드에서</sub>
</p>

## 배경

안드로이드 2.3이나 4.x 폰은 루트 인증서가 몇 해 전에 만료되었고, 크롬 같은 브라우저도 더 이상 업데이트되지 않습니다. 그래서 오늘날의 홈페이지, 특히 GitHub에 접속하지 못하고, 구글 플레이 스토어는 물론 F-Droid 같은 서드파티 스토어에도 들어갈 수 없습니다. **ReteGet은 들어갈 길을 스스로 갖고 다닙니다.** 이런 폰에서도 인터넷으로 파일을 내려받게 해 주고, 주소 패턴을 알아보아 GitHub 등에서 최신 패키지를 찾아 받고 설치까지 이어 줍니다.

## ReteGet이 좋은 이유

- **안드로이드 2.3에서도 되는 HTTPS.** 순수 Java로 만든 자체 TLS 1.3·1.2 엔진. X25519, AES-GCM, ECDSA, RSA-PSS와 인증서 검증까지 직접 하고, RFC 8448과 바이트 단위로 대조했으며, 안드로이드 2.3.7에서 GitHub 다운로드로 확인했습니다. 인증서와 호스트 이름 확인은 절대 건너뛰지 않습니다. [자세히](https://rubidus-api.github.io/reteget_apk/ko/manual/reference-tls.html)
- **업데이트는 한 번에.** 버전 자리에 `{1}`을 넣어 주소를 한 번만 적어 두세요. **Latest**가 릴리즈 목록을 읽고, 버전을 제대로 정렬해(0.3.9 다음 0.3.10) 가장 새 것을 큐에 넣습니다. ReteGet, ReteClock, ReteKey, ReteSpice는 기본으로 들어 있습니다. [자세히](https://rubidus-api.github.io/reteget_apk/ko/manual/download-latest.html)
- **설치 전에 확인.** SHA-256, SHA-1, MD5, SHA-512를 어떤 모양으로 붙여넣어도 검증하고, APK의 서명 키를 설치된 앱·이전 다운로드와 비교합니다. 설치는 언제나 안드로이드 자신의 화면에서 직접 확인합니다. [자세히](https://rubidus-api.github.io/reteget_apk/ko/manual/reference-checks.html)
- **내 서버에서도.** 자체 SSH-2 클라이언트로 SFTP(키는 폰에서 만들 수 있습니다), 인증서를 고정하는 FTPS, FTP, WebDAV. 폴더를 탐색해 하위 폴더까지 통째로 받습니다. [자세히](https://rubidus-api.github.io/reteget_apk/ko/manual/servers-sftp.html)
- **나쁜 네트워크에도 끈기 있게.** 앱을 닫아도 남는 큐로 하나씩 받습니다. 끊긴 다운로드는 멈춘 곳부터 이어받고, 서버에서 파일이 바뀌었으면 두 판을 섞지 않고 처음부터 받습니다. [자세히](https://rubidus-api.github.io/reteget_apk/ko/manual/download-resume.html)
- **작고 투명하게.** APK 300 KB 미만. 단일 dex, 외부 라이브러리 없음, Gradle 없이 빌드. 재현 가능한 빌드라서 F-Droid는 여기 공개된 바로 그 APK를 배포합니다. [자세히](https://rubidus-api.github.io/reteget_apk/ko/manual/reference-build.html)

그 밖에도 `https://` 다운로드가 평문 `http://`로 떨어지기 전에 묻고, 비밀번호는 입력한 그 서버에만 보냅니다. 설정은 평문 파일 하나로 다른 폰에 옮겨 갑니다.

## 받기

- [**F-Droid**](https://f-droid.org/packages/com.reteget/) 또는 [**GitHub 릴리즈**](https://github.com/rubidus-api/reteget_apk/releases/latest). 안드로이드 2.3 이상 모든 버전에 APK 하나면 됩니다.
- 폰으로 아직 받을 수 없다면 처음 한 번만 옮겨 주세요. 그다음부터는 ReteGet이 스스로를 업데이트합니다.
- 0.3.3 이하(`org.reteget.apk`)를 쓰고 계셨다면 [`com.reteget`으로 옮기기](https://rubidus-api.github.io/reteget_apk/ko/manual/start-install.html#034에서-앱-식별자가-바뀌었습니다)를 보세요.

## 문서

자세한 내용은 **[사용 설명서](https://rubidus-api.github.io/reteget_apk/ko/manual/)** 열아홉 장에 있습니다. 큐, 템플릿과 프리셋, Latest, 폴더 탐색, HTTP·FTP(S)·SFTP, 안전한 연결, 체크섬과 서명 키, 설치, 설정. [PDF](https://rubidus-api.github.io/reteget_apk/manual/reteget-manual-ko.pdf)와 [오프라인 ZIP](https://rubidus-api.github.io/reteget_apk/manual/reteget-manual-ko-html.zip)으로도 받을 수 있습니다.

직접 빌드하려면 `scripts/build.sh`(안드로이드 SDK 커맨드라인 도구, Gradle 불필요), 테스트는 `scripts/test.sh`입니다. [소스에서 빌드하기](https://rubidus-api.github.io/reteget_apk/ko/manual/reference-build.html)와 [F-Droid 안내](docs/fdroid/README.md)를 보세요.

## 이름

*rete*는 라틴어로 *그물*, *-get*은 `wget`처럼 가져온다는 뜻입니다. **레이-테-겟**, 편하시면 **리-티-겟**으로 읽으세요([자세히](https://rubidus-api.github.io/reteget_apk/ko/manual/reference-name.html)). ReteGet은 [ReteClock](https://github.com/rubidus-api/reteclock_apk), [ReteKey](https://github.com/rubidus-api/retekey_apk), [ReteSpice](https://github.com/rubidus-api/retespice_apk)와 함께 rete 시리즈입니다.

## 저작권과 라이선스

Copyright (c) 2026 rubidus <rubidus [at] gmail.com>.
MIT. `LICENSE` 파일을 참고해 주십시오.
