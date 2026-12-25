import ctypes,hashlib,json,os,re,shutil,string,sys,tempfile,time,uuid
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import psutil
import qtawesome as qta
import lang
from lang import tr
from PySide6.QtCore import Qt,QThread,Signal,QSize
from PySide6.QtWidgets import *
data_dir=Path.home()/".vigia"
quar_dir=data_dir/"quarentena"
config_file=data_dir/"config.json"
index_file=data_dir/"quarentena.json"
sigs_file=data_dir/"hashes.txt"
cache_file=data_dir/"cache.json"
lang_file=data_dir/"lang.txt"
windir=os.path.normcase(os.getenv("SystemRoot",r"C:\Windows"))+os.sep
quar_dir.mkdir(parents=True,exist_ok=True)
eicar=b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-" b"STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
runnable={".exe",".scr",".com",".bat",".cmd",".pif",".vbs",".js",".jse",".wsf",".ps1",".hta",".msi"}
decoy={".jpg",".jpeg",".png",".gif",".pdf",".doc",".docx",".xls",".xlsx",".txt",".mp3",".mp4",".zip"}
scripts={".ps1",".bat",".cmd",".vbs",".js",".jse",".wsf",".hta"}
risky=runnable|scripts|{"",".dll",".sys",".cpl",".jar",".lnk",".zip",".rar",".7z",".iso",".docm",".xlsm",".pptm"}
rules=[(rb"powershell[^\r\n]{0,80}\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}","PowerShell com comando codificado"),
(rb"(iex|invoke-expression)[^\r\n]{0,120}(downloadstring|frombase64string)","Baixa ou decodifica código e executa"),
(rb"(downloadstring|downloadfile)[^\r\n]{0,200}(iex|invoke-expression|start-process)","Baixa e executa um arquivo"),
(rb"vssadmin(\.exe)?\s+delete\s+shadows","Apaga cópias de sombra (comum em ransomware)"),
(rb"invoke-mimikatz|sekurlsa::logonpasswords","Ferramenta de roubo de senhas"),
(rb"set-mppreference[^\r\n]{0,80}-disablerealtimemonitoring\s+(\$true|1)","Desativa a proteção do Windows")]
def load_json(path,default):
    try:return json.loads(path.read_text(encoding="utf-8"))
    except (OSError,ValueError):return default
def save_json(path,value):
    path.write_text(json.dumps(value,indent=2,ensure_ascii=False),encoding="utf-8")
def load_sigs():
    try:return {m.group(0).lower() for line in sigs_file.open(encoding="utf-8",errors="ignore") if not line.startswith("#") for m in [re.search(r"\b[a-fA-F0-9]{64}\b",line)] if m}
    except OSError:return set()
def norm(path):
    return os.path.normcase(os.path.abspath(path))
def inside(path,roots):
    return any(path==r or path.startswith(r.rstrip(os.sep)+os.sep) for r in roots)
def inspect(path,sigs):
    name=os.path.basename(path).lower()
    stem,ext=os.path.splitext(name)
    with open(path,"rb") as f:
        head=f.read(4096)
        if head.startswith(eicar):return "Malware","Arquivo de teste EICAR"
        if sigs and ext in risky and os.path.getsize(path)<=200*1024*1024:
            f.seek(0)
            digest=hashlib.file_digest(f,"sha256")
            if digest.hexdigest() in sigs:return "Malware","Assinatura conhecida"
        if ext in runnable and os.path.splitext(stem)[1].strip() in decoy:return "Suspeito","Extensão dupla"
        if ext in decoy and head.startswith(b"MZ") and b"This program" in head:return "Suspeito","Programa disfarçado de outro tipo"
        if name=="autorun.inf" and b"open=" in head.lower():return "Suspeito","Autorun que abre programa"
        if ext in scripts:
            f.seek(0)
            body=f.read(1<<20).replace(b"\x00",b"").lower()
            for pattern,reason in rules:
                if re.search(pattern,body):return "Suspeito",reason
    return None
def quick_roots():
    home=Path.home()
    roots=[home/"Downloads",home/"Desktop",Path(tempfile.gettempdir())]
    if os.getenv("APPDATA"):roots.append(Path(os.getenv("APPDATA"))/"Microsoft/Windows/Start Menu/Programs/Startup")
    return [str(r) for r in roots if r.is_dir()]
def full_roots():
    if os.name=="nt":return [f"{d}:\\" for d in string.ascii_uppercase if os.path.exists(f"{d}:\\")]
    return ["/"]
def check_process(proc,sigs,excluded):
    exe=proc.info["exe"]
    if exe and inside(norm(exe),excluded):return None
    cmd=" ".join(proc.info["cmdline"] or []).encode(errors="ignore").lower()
    for pattern,reason in rules:
        if re.search(pattern,cmd):return "Processo",reason,False
    if not exe:return None
    name=os.path.basename(exe).lower()
    if os.name=="nt" and name in {"svchost.exe","lsass.exe","csrss.exe","winlogon.exe","services.exe","explorer.exe"} and not norm(exe).startswith(windir):
        return "Suspeito","Imita um processo do Windows",True
    try:hit=inspect(exe,sigs)
    except OSError:hit=None
    if hit:return *hit,True
    if inside(norm(exe),[norm(tempfile.gettempdir())]):return "Suspeito","Rodando da pasta temporária",True
class Scanner(QThread):
    found=Signal(str,str,str,int,bool)
    progress=Signal(int,str)
    done=Signal(int,int,bool)
    def __init__(self,roots,excluded,quick,procs):
        super().__init__()
        self.quick=quick
        self.procs=procs
        self.roots=roots
        self.excluded=[norm(p) for p in excluded+[str(data_dir)]]
        if os.name!="nt":self.excluded+=["/proc","/sys","/dev"]
    def walk(self):
        stack=list(self.roots)
        wanted=risky if self.quick else risky|decoy
        while stack and not self.isInterruptionRequested():
            try:
                with os.scandir(stack.pop()) as entries:
                    for e in entries:
                        try:
                            if e.is_symlink() or getattr(e,"is_junction",lambda:False)():continue
                            if inside(norm(e.path),self.excluded):continue
                            if e.is_dir():
                                stack.append(e.path)
                                continue
                            name=e.name.lower()
                            if not e.is_file() or (os.path.splitext(name)[1] not in wanted and name!="autorun.inf"):continue
                            st=e.stat()
                            yield e.path,[st.st_size,st.st_mtime_ns]
                        except OSError:self.errors+=1
            except OSError:self.errors+=1
    def check(self,item):
        path,stamp=item
        if self.isInterruptionRequested():return path,stamp,None
        if self.cache.get(path)==stamp:return path,stamp,()
        try:return path,stamp,inspect(path,self.sigs) or ()
        except OSError:return path,stamp,False
    def run(self):
        self.sigs=load_sigs()
        self.count=self.errors=self.last=0
        version=str(sigs_file.stat().st_mtime_ns) if sigs_file.exists() else "0"
        saved=load_json(cache_file,{})
        self.cache=saved.get("files",{}) if saved.get("version")==version else {}
        if self.procs:self.scan_processes()
        batch=[]
        with ThreadPoolExecutor(min(32,(os.cpu_count() or 4)*4)) as pool:
            for item in self.walk() if self.roots else []:
                batch.append(item)
                if len(batch)==512:
                    self.consume(pool,batch)
                    batch=[]
            self.consume(pool,batch)
        try:cache_file.write_text(json.dumps({"version":version,"files":self.cache}),encoding="utf-8")
        except (OSError,UnicodeError):pass
        self.done.emit(self.count,self.errors,self.isInterruptionRequested())
    def scan_processes(self):
        for proc in psutil.process_iter(["pid","exe","cmdline"]):
            if self.isInterruptionRequested():return
            if proc.pid==os.getpid():continue
            hit=check_process(proc,self.sigs,self.excluded)
            self.count+=1
            if hit:self.found.emit(hit[0],hit[1],proc.info["exe"] or "",proc.pid,hit[2])
            self.tick(proc.info["exe"] or "")
    def consume(self,pool,batch):
        for path,stamp,hit in pool.map(self.check,batch):
            if hit is None:continue
            if hit is False:self.errors+=1
            else:
                self.count+=1
                if hit:self.found.emit(*hit,path,0,True)
                else:self.cache[path]=stamp
            self.tick(path)
    def tick(self,path):
        if time.monotonic()-self.last>0.1:
            self.last=time.monotonic()
            self.progress.emit(self.count,path)
style="""
*{color:#fff;font-family:'Segoe UI','Inter',sans-serif;font-size:13px;outline:0}
QMainWindow,QWidget#page,QMessageBox,QFileDialog{background:#000}
QWidget#side{background:#0d0d0d;border-right:1px solid #222}
QLabel#title{font-size:22px;font-weight:600}
QLabel#muted{color:#9a9a9a}
QPushButton{background:#161616;border:1px solid #2a2a2a;border-radius:6px;padding:9px 16px}
QPushButton:hover{background:#222}
QPushButton:pressed{background:#2c2c2c}
QPushButton:focus{border-color:#777}
QPushButton:disabled{color:#555}
QPushButton#nav{background:transparent;border:1px solid transparent;text-align:left;padding:10px 12px}
QPushButton#nav:hover{background:#161616}
QPushButton#nav:checked{background:#1f1f1f}
QPushButton#nav:focus{border-color:#555}
QTextBrowser,QTreeWidget,QListWidget{background:#000;border:1px solid #222;border-radius:6px}
QTreeWidget::item,QListWidget::item{padding:7px 4px}
QTreeWidget::item:selected,QListWidget::item:selected{background:#222}
QHeaderView::section{background:#0d0d0d;color:#9a9a9a;border:0;border-bottom:1px solid #222;padding:8px}
QComboBox,QComboBox QAbstractItemView{background:#161616;border:1px solid #2a2a2a;border-radius:6px;padding:7px 12px;min-width:200px;selection-background-color:#333}
QProgressBar{background:#1a1a1a;border:0;border-radius:2px;max-height:4px}
QProgressBar::chunk{background:#fff;border-radius:2px}
QScrollBar:vertical{background:#000;width:10px}
QScrollBar:horizontal{background:#000;height:10px}
QScrollBar::handle{background:#333;border-radius:5px;min-height:30px;min-width:30px}
QScrollBar::add-line,QScrollBar::sub-line{width:0;height:0}
"""
def icon(name):
    return qta.icon(name,color="white",color_disabled="#555")
def button(text,glyph,action):
    b=QPushButton(icon(glyph)," "+text)
    b.setCursor(Qt.PointingHandCursor)
    b.clicked.connect(action)
    return b
def label(text,name):
    l=QLabel(text)
    l.setObjectName(name)
    return l
def table(headers):
    t=QTreeWidget()
    t.setHeaderLabels(headers)
    t.setRootIsDecorated(False)
    t.setSelectionMode(QAbstractItemView.ExtendedSelection)
    t.header().setSectionResizeMode(QHeaderView.ResizeToContents)
    return t
class Window(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Vigia")
        self.setWindowIcon(icon("fa5s.shield-alt"))
        self.resize(940,600)
        self.scanner=None
        self.excluded=load_json(config_file,[])
        try:lang.current=lang_file.read_text().strip()
        except OSError:pass
        self.build()
    def build(self):
        root=QWidget()
        layout=QHBoxLayout(root)
        layout.setContentsMargins(0,0,0,0)
        layout.setSpacing(0)
        side=QWidget()
        side.setObjectName("side")
        side.setFixedWidth(190)
        menu=QVBoxLayout(side)
        menu.setContentsMargins(12,18,12,12)
        self.pages=QStackedWidget()
        group=QButtonGroup(root)
        for i,(text,glyph,page) in enumerate([(tr("Verificar"),"fa5s.search",self.scan_page()),(tr("Exclusões"),"fa5s.ban",self.exclude_page()),(tr("Quarentena"),"fa5s.box",self.quar_page()),(tr("Ajuda"),"fa5s.question-circle",self.help_page()),(tr("Configurações"),"fa5s.cog",self.settings_page())]):
            b=button(text,glyph,lambda _,n=i:self.pages.setCurrentIndex(n))
            b.setObjectName("nav")
            b.setCheckable(True)
            b.setChecked(i==0)
            b.setIconSize(QSize(16,16))
            group.addButton(b)
            menu.addWidget(b)
            self.pages.addWidget(page)
        menu.addStretch()
        layout.addWidget(side)
        layout.addWidget(self.pages)
        self.setCentralWidget(root)
    def page(self,title,hint):
        w=QWidget()
        w.setObjectName("page")
        box=QVBoxLayout(w)
        box.setContentsMargins(24,20,24,20)
        box.setSpacing(12)
        box.addWidget(label(title,"title"))
        box.addWidget(label(hint,"muted"))
        return w,box
    def row(self,box,*widgets):
        line=QHBoxLayout()
        for w in widgets:line.addWidget(w)
        line.addStretch()
        box.addLayout(line)
    def scan_page(self):
        w,box=self.page(tr("Verificar"),tr("A rápida olha só programas, scripts e compactados nas pastas mais visadas."))
        self.quick=button(tr("Varredura rápida"),"fa5s.bolt",lambda:self.start(quick_roots(),True,True))
        self.full=button(tr("Varredura completa"),"fa5s.hdd",lambda:self.start(full_roots(),False,True))
        self.ram=button(tr("Processos"),"fa5s.microchip",lambda:self.start([],True,True))
        self.stop=button(tr("Parar"),"fa5s.stop",lambda:self.scanner.requestInterruption())
        self.stop.setEnabled(False)
        self.row(box,self.quick,self.full,self.ram,self.stop)
        self.bar=QProgressBar()
        self.bar.setTextVisible(False)
        self.bar.setRange(0,1)
        box.addWidget(self.bar)
        self.status=label(tr("Nenhuma verificação feita ainda."),"muted")
        self.status.setSizePolicy(QSizePolicy.Ignored,QSizePolicy.Preferred)
        box.addWidget(self.status)
        self.results=table([tr("Tipo"),tr("Motivo"),tr("Arquivo")])
        box.addWidget(self.results)
        self.row(box,button(tr("Mover para quarentena"),"fa5s.box",self.quarantine),button(tr("Encerrar processo"),"fa5s.times",self.kill),button(tr("Importar assinaturas"),"fa5s.upload",self.import_sigs))
        return w
    def help_page(self):
        w,box=self.page(tr("Ajuda"),tr("O que cada coisa faz."))
        text=QTextBrowser()
        topics=[(tr("Varredura rápida"),tr("Olha os processos abertos e os programas, scripts e compactados em downloads, área de trabalho, temporários e inicialização.")),
        (tr("Varredura completa"),tr("Passa pelos processos e por todos os discos, incluindo imagens e documentos que podem esconder um programa. Demora mais na primeira vez.")),
        (tr("Processos"),tr("Verifica só o que está rodando agora: o arquivo de cada programa e o comando usado para abrir. Não lê o conteúdo da memória RAM.")),
        (tr("Encerrar processo"),tr("Fecha o programa selecionado. O arquivo continua no disco.")),
        (tr("Quarentena"),tr("Tira o arquivo do lugar para ele não ser aberto. Dá para restaurar ou excluir de vez.")),
        (tr("Exclusões"),tr("Pastas e arquivos que o Vigia ignora.")),
        (tr("Importar assinaturas"),tr("Carrega uma lista .txt de hashes SHA-256 de malwares conhecidos.")),
        (tr("Malware e Suspeito"),tr("Malware bateu com uma assinatura ou com o teste EICAR. Suspeito só tem cara estranha, confira antes de apagar.")),
        (tr("Lembrete"),tr("Isso não substitui um antivírus. Deixe o Windows Defender ligado."))]
        text.setHtml("".join(f"<p><b>{tr(t)}</b><br>{tr(d)}</p>" for t,d in topics))
        box.addWidget(text)
        return w
    def settings_page(self):
        w,box=self.page(tr("Configurações"),tr("Idioma"))
        self.combo=QComboBox()
        for code,name in lang.names.items():self.combo.addItem(name,code)
        self.combo.setCurrentIndex(max(0,self.combo.findData(lang.current)))
        self.combo.activated.connect(self.set_language)
        self.row(box,self.combo)
        box.addStretch()
        return w
    def set_language(self):
        lang.current=self.combo.currentData()
        lang_file.write_text(lang.current)
        found=[]
        for n in range(self.results.topLevelItemCount()):
            i=self.results.topLevelItem(n)
            found.append((i.data(0,Qt.UserRole+1),i.data(1,Qt.UserRole+1),i.text(2),i.data(0,Qt.UserRole),i.data(1,Qt.UserRole)))
        self.build()
        for row in found:self.add_result(*row)
        self.pages.setCurrentIndex(4)
        self.centralWidget().findChildren(QButtonGroup)[0].buttons()[4].setChecked(True)
    def exclude_page(self):
        w,box=self.page(tr("Exclusões"),tr("O que estiver nesta lista não é verificado."))
        self.elist=QListWidget()
        self.elist.addItems(self.excluded)
        self.elist.setSelectionMode(QAbstractItemView.ExtendedSelection)
        box.addWidget(self.elist)
        self.row(box,button(tr("Adicionar pasta"),"fa5s.folder-plus",lambda:self.exclude(QFileDialog.getExistingDirectory(self,tr("Escolher pasta")))),
            button(tr("Adicionar arquivos"),"fa5s.file",lambda:self.exclude(*QFileDialog.getOpenFileNames(self,tr("Escolher arquivos"))[0])),
            button(tr("Remover"),"fa5s.trash",self.unexclude))
        return w
    def quar_page(self):
        w,box=self.page(tr("Quarentena"),tr("Arquivos isolados. Dá para restaurar se for alarme falso."))
        self.qlist=table([tr("Motivo"),tr("Local original")])
        box.addWidget(self.qlist)
        self.row(box,button(tr("Restaurar"),"fa5s.undo",self.restore),button(tr("Excluir de vez"),"fa5s.trash",self.delete))
        self.refresh_quar()
        return w
    def exclude(self,*paths):
        for p in paths:
            if p and os.path.abspath(p) not in self.excluded:
                self.excluded.append(os.path.abspath(p))
                self.elist.addItem(os.path.abspath(p))
        save_json(config_file,self.excluded)
    def unexclude(self):
        for item in self.elist.selectedItems():
            self.excluded.remove(item.text())
            self.elist.takeItem(self.elist.row(item))
        save_json(config_file,self.excluded)
    def start(self,roots,quick,procs):
        self.results.clear()
        self.quick.setEnabled(False)
        self.full.setEnabled(False)
        self.ram.setEnabled(False)
        self.combo.setEnabled(False)
        self.stop.setEnabled(True)
        self.bar.setRange(0,0)
        self.scanner=Scanner(roots,list(self.excluded),quick,procs)
        self.scanner.found.connect(self.add_result)
        self.scanner.progress.connect(self.show_progress)
        self.scanner.done.connect(self.finish)
        self.scanner.start()
    def show_progress(self,count,path):
        self.status.setText(self.status.fontMetrics().elidedText(tr("{} itens").format(count)+f"   {path}",Qt.ElideMiddle,self.status.width()))
    def finish(self,count,errors,stopped):
        self.quick.setEnabled(True)
        self.full.setEnabled(True)
        self.ram.setEnabled(True)
        self.combo.setEnabled(True)
        self.stop.setEnabled(False)
        self.bar.setRange(0,1)
        self.bar.setValue(0 if stopped else 1)
        state=tr("Verificação interrompida") if stopped else tr("Verificação concluída")
        self.status.setText(tr("{}. {} itens verificados, {} alertas, {} sem acesso.").format(state,count,self.results.topLevelItemCount(),errors))
    def add_result(self,kind,reason,path,pid,movable):
        item=QTreeWidgetItem([tr(kind),tr(reason),path])
        item.setData(0,Qt.UserRole,pid)
        item.setData(1,Qt.UserRole,movable)
        item.setData(0,Qt.UserRole+1,kind)
        item.setData(1,Qt.UserRole+1,reason)
        self.results.addTopLevelItem(item)
    def stop_process(self,item):
        try:
            proc=psutil.Process(item.data(0,Qt.UserRole))
            if item.text(2) and norm(proc.exe())!=norm(item.text(2)):return True
            proc.kill()
            proc.wait(3)
        except psutil.NoSuchProcess:pass
        except (psutil.Error,OSError) as e:
            QMessageBox.warning(self,"Vigia",tr("Não foi possível encerrar:")+f"\n{e}")
            return False
        return True
    def kill(self):
        items=[i for i in self.results.selectedItems() if i.data(0,Qt.UserRole)]
        if not items or not self.confirm(tr("Encerrar {} processo(s)?").format(len(items))):return
        for item in items:
            if self.stop_process(item):item.setText(1,f'{item.text(1)} ({tr("encerrado")})')
    def confirm(self,text):
        box=QMessageBox(QMessageBox.Question,"Vigia",text,parent=self)
        yes=box.addButton(tr("Sim"),QMessageBox.YesRole)
        box.addButton(tr("Não"),QMessageBox.NoRole)
        box.exec()
        return box.clickedButton()==yes
    def quarantine(self):
        items=self.results.selectedItems()
        if not items or not self.confirm(tr("Mover {} arquivo(s) para a quarentena?").format(len(items))):return
        index=load_json(index_file,{})
        for item in items:
            if not item.data(1,Qt.UserRole) or norm(item.text(2)).startswith(windir):
                QMessageBox.information(self,"Vigia",tr("Esse item é do sistema ou foi marcado pelo comando. Use Encerrar processo."))
                continue
            if item.data(0,Qt.UserRole) and not self.stop_process(item):continue
            key=uuid.uuid4().hex
            try:shutil.move(item.text(2),quar_dir/f"{key}.quar")
            except OSError as e:
                QMessageBox.warning(self,"Vigia",tr("Não foi possível mover:")+f"\n{e}")
                continue
            index[key]={"path":item.text(2),"reason":item.data(1,Qt.UserRole+1)}
            save_json(index_file,index)
            self.results.takeTopLevelItem(self.results.indexOfTopLevelItem(item))
        self.refresh_quar()
    def refresh_quar(self):
        self.qlist.clear()
        for key,entry in load_json(index_file,{}).items():
            item=QTreeWidgetItem([tr(entry["reason"]),entry["path"]])
            item.setData(0,Qt.UserRole,key)
            self.qlist.addTopLevelItem(item)
    def restore(self):
        index=load_json(index_file,{})
        for item in self.qlist.selectedItems():
            key=item.data(0,Qt.UserRole)
            target=Path(index[key]["path"])
            try:
                if target.exists():raise OSError(tr("Já existe um arquivo em {}").format(target))
                target.parent.mkdir(parents=True,exist_ok=True)
                shutil.move(quar_dir/f"{key}.quar",target)
                del index[key]
            except OSError as e:QMessageBox.warning(self,"Vigia",str(e))
        save_json(index_file,index)
        self.refresh_quar()
    def delete(self):
        items=self.qlist.selectedItems()
        if not items or not self.confirm(tr("Excluir de vez? Não tem como desfazer.")):return
        index=load_json(index_file,{})
        for item in items:
            key=item.data(0,Qt.UserRole)
            try:
                (quar_dir/f"{key}.quar").unlink(missing_ok=True)
                del index[key]
            except OSError as e:QMessageBox.warning(self,"Vigia",str(e))
        save_json(index_file,index)
        self.refresh_quar()
    def import_sigs(self):
        source=QFileDialog.getOpenFileName(self,tr("Lista de hashes SHA-256"),filter=tr("Texto (*.txt *.csv)"))[0]
        if not source:return
        try:
            if Path(source).resolve()!=sigs_file.resolve():shutil.copyfile(source,sigs_file)
        except OSError as e:
            QMessageBox.warning(self,"Vigia",str(e))
            return
        QMessageBox.information(self,"Vigia",tr("{} assinaturas carregadas.").format(len(load_sigs())))
    def closeEvent(self,event):
        if self.scanner and self.scanner.isRunning():
            self.scanner.requestInterruption()
            self.scanner.wait()
        event.accept()
if __name__=="__main__":
    app=QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setStyleSheet(style)
    window=Window()
    if os.name=="nt":
        ctypes.windll.dwmapi.DwmSetWindowAttribute(int(window.winId()),20,ctypes.byref(ctypes.c_int(1)),4)
    window.show()
    sys.exit(app.exec())
