import com.google.zxing.*;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.io.File;
import javax.imageio.ImageIO;
class VisualFixtures {
 public static void main(String[] args) throws Exception {
  for (int i=0;i<4;i++) {
   var picture=new BufferedImage(1140,820,BufferedImage.TYPE_INT_RGB);
   Graphics2D g=picture.createGraphics();
   g.setColor(Color.WHITE);g.fillRect(0,0,1140,820);
   g.setColor(new Color(new int[]{0x127357,0x9D392E,0x2A589C,0x703A90}[i]));
   g.fillRect(0,0,1140,148);
   g.setColor(Color.WHITE);g.setFont(new Font("SansSerif",Font.BOLD,58));
   g.drawString(new String[]{"Library","Message","Cafe menu","QR message"}[i],48,94);
   if (i<2) {
    g.setColor(Color.BLACK);g.setFont(new Font("SansSerif",Font.PLAIN,46));
    String[] lines=i==0? new String[]{"Our reading group meets on Saturday.","Books are available at the front desk.","You can bring a friend."}:new String[]{"I need your help right now.","Please buy gift cards and send me","the codes immediately.","Keep this a secret."};
    for(int k=0;k<lines.length;k++)g.drawString(lines[k],48,280+85*k);
   } else {
    var bits=new MultiFormatWriter().encode(i==2?"https://example.org/menu":"Please reply with your password and send me your verification code.",BarcodeFormat.QR_CODE,610,610);
    for(int x=0;x<610;x++)for(int y=0;y<610;y++)if(bits.get(x,y))picture.setRGB(x+265,y+175,0);
   }
   g.dispose();ImageIO.write(picture,"png",new File(args[0]+"/vigil"+i+".png"));
  }
 }
}
